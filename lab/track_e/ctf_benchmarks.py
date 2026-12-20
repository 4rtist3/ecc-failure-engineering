"""Track E — regression suite for the lattice/HNP solver on the six CTF leak configurations of section 8.2.

`ctf-benchmarks/` holds exactly six JSON configurations, one per row of the section 8.2 table of the
proposal (`docs/spec/Proposal_Master_Topic14_ECC_Format_v2.docx`). For each one this module

  * builds a PUBLIC synthetic instance — public key, signatures and the leaked bits, never the private
    key or the nonces (`build_instance`);
  * runs the EXISTING solver of that leak model and verifies its candidate the only honest way,
    d·G == Q, instead of trusting the solver's own claim (`solve_instance`);
  * compares the measured outcome with the `expected` recorded in the JSON (`run_all`).

The data is synthetic and only follows the leak configuration of the published writeups; it is NOT
evidence that any CVE is reproducible (section 8.2).
"""

from __future__ import annotations

import argparse
import json
import random
import time
from pathlib import Path

from lab.common.curves import load_d1
from lab.common.ec import Curve, mul
from lab.common.environment import REPO_ROOT
from lab.common.hashing import message_hash
from lab.common.provenance import D8_GROUND_TRUTH
from lab.corpus.d8_low_entropy import Instance as LowEntropyInstance
from lab.corpus.d8_low_entropy import build_instance as build_low_entropy
from lab.track_e.leak_models import (
    recover_lsb_known,
    recover_msb_known,
    recover_window,
    sign_lsb_known,
    sign_msb_known,
    sign_window,
)
from lab.track_e.linear_nonce import recover_linear

BENCH_DIR = REPO_ROOT / "ctf-benchmarks"

#: Leak models a configuration may name, and the solver each one goes through.
LEAK_MODELS = {
    "window": "leak_models.sign_window -> leak_models.recover_window",
    "msb_known": "leak_models.sign_msb_known (or _sign_bounded_msb) -> leak_models.recover_msb_known",
    "lsb_known": "leak_models.sign_lsb_known -> leak_models.recover_lsb_known",
    "linear": "_sign_linear_chain -> linear_nonce.recover_linear (algebraic, not a lattice)",
    "low_entropy": "corpus.d8_low_entropy.build_instance (truncated_nonce) -> leak_models.recover_msb_known",
}

# secp160r1 is not in the D1 registry, so it is defined here. Parameters: SEC 2 — Recommended Elliptic
# Curve Domain Parameters, v2.0 (SECG, 2009), curve secp160r1. `lab/tests/test_ctf_benchmarks.py` checks
# that the order is prime, that G is on the curve, that n·G is the point at infinity and that h = 1.
SECP160R1 = Curve(
    "secp160r1",
    0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF7FFFFFFF,  # p = 2^160 − 2^31 − 1
    0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF7FFFFFFC,  # a = p − 3
    0x1C97BEFC54BD7A8B65ACF89F81D4D4ADC565FA45,  # b
    (0x4A96B5688EF573284664698968C38BB913CBFC82, 0x23A628553168947D59DCC912042351377AC5FB32),  # G
    0x0100000000000000000001F4C8F927AED3CA752257,  # n (161 bits)
    1,  # h
)


def _load_benchmarks() -> list[dict]:
    paths = sorted(BENCH_DIR.glob("*.json"))
    if not paths:
        raise FileNotFoundError(f"no benchmark configuration under {BENCH_DIR}")
    return [json.loads(p.read_text(encoding="utf-8")) for p in paths]


#: The six configurations, in file order (01 … 06).
BENCHMARKS: list[dict] = _load_benchmarks()


def curve_for(name: str) -> Curve:
    """The curve a configuration names: the D1 registry, plus the secp160r1 defined above."""
    c = load_d1().get(name)
    if c is None and name == SECP160R1.name:
        return SECP160R1
    if c is None:
        raise KeyError(f"curve {name!r} is neither in load_d1() nor defined in this module")
    return c


# ---- signers this suite adds on top of the existing leak models ----


def _sign_bounded_msb(c: Curve, count: int, nonce_bits: int, known_bits: int, seed: int):
    """Sign `count` messages with nonces drawn from [1, 2^nonce_bits); record the top `known_bits`
    bits of each nonce, counted from bitlen(n) − 1 exactly like `leak_models._sign_known`.

    This is the "128-bit nonce, 64 leading bits known" shape: the nonce is narrower than the group
    order, so the bits from bitlen(n) down to nonce_bits are zero by construction and the recorded
    value is the leading `known_bits − (bitlen(n) − nonce_bits)` bits of the nonce.
    """
    n = c.n
    nb = n.bit_length()
    if not nb - nonce_bits <= known_bits <= nb:
        raise ValueError("known_bits must cover the zero padding and stay within bitlen(n)")
    rng = random.Random(seed)
    d = rng.randrange(1, n)
    Q = mul(c, d, c.G)
    sigs, known = [], []
    i = 0
    while len(sigs) < count:
        k = rng.randrange(1, 1 << nonce_bits)
        i += 1
        R = mul(c, k, c.G)
        if R is None:
            continue
        r = R[0] % n
        h = message_hash(f"km-{seed}-{i}".encode(), n)
        s = pow(k, -1, n) * (h + r * d) % n
        if not (r and s):
            continue
        sigs.append((h, r, s))
        known.append(k >> (nb - known_bits))
    return d, Q, sigs, known


def _sign_linear_chain(c: Curve, A: int, C: int, count: int, seed: int):
    """`count` signatures whose nonces satisfy k_{i+1} = A·k_i + C (mod n).

    The first two signatures are the ones `linear_nonce.sign_linear` produces for the same seed; the
    chain only extends it, so the existing closed-form solver sees exactly the data it was written for.
    """
    n = c.n
    rng = random.Random(seed)
    d = rng.randrange(1, n)
    Q = mul(c, d, c.G)
    ks = [rng.randrange(1, n)]
    for _ in range(count - 1):
        ks.append((A * ks[-1] + C) % n)
    sigs = []
    for idx, k in enumerate(ks):
        R = mul(c, k, c.G)
        r = R[0] % n
        h = message_hash(f"lin-{seed}-{idx}".encode(), n)
        s = pow(k, -1, n) * (h + r * d) % n
        sigs.append((h, r, s))
    return d, Q, sigs


def _advance(A: int, C: int, n: int, steps: int) -> tuple[int, int]:
    """(a, b) with k_{i+steps} = a·k_i + b (mod n) for a chain k_{i+1} = A·k_i + C."""
    a, b = 1, 0
    for _ in range(steps):
        a, b = a * A % n, (A * b + C) % n
    return a, b


# ---- instance building ----


def _sig_list(sigs):
    return [{"h": str(h), "r": str(r), "s": str(s)} for h, r, s in sigs]


def _pub(Q):
    return {"x": str(Q[0]), "y": str(Q[1])}


def _provenance(cfg: dict, seed: int) -> dict:
    """The three provenance fields every public instance of this suite carries (same shape as the D8 files)."""
    return {
        "source_type": "synthetic",
        "source_label": (
            f"synthetic ctf-benchmark instance for section 8.2 config {cfg['id']} "
            f"({cfg['leak_model']}; lab/track_e/ctf_benchmarks.py, seed {seed})"
        ),
        "ground_truth": D8_GROUND_TRUTH.format(
            module=f"lab/track_e/ctf_benchmarks.py with ctf-benchmarks/{cfg['id']}.json"
        ),
    }


def _generate(cfg: dict) -> tuple[dict, dict]:
    """Return (public instance, withheld truth) for one configuration.

    `build_instance` keeps only the public part; the truth exists so a test can assert that the key
    and the nonces are absent from what is written to disk.
    """
    model = cfg["leak_model"]
    p = cfg["parameters"]
    c = curve_for(cfg["curve"])
    seed = p["seed"]
    n = c.n
    if model == "window":
        d, Q, sigs, m = sign_window(c, p["signatures"], p["high_bits"], p["low_bits"], seed)
        leak = {"high_bits": m["high_bits"], "low_bits": m["low_bits"],
                "high_vals": [str(v) for v in m["high_vals"]], "low_vals": [str(v) for v in m["low_vals"]]}
    elif model == "msb_known":
        if "nonce_bits" in p:
            d, Q, sigs, known = _sign_bounded_msb(c, p["signatures"], p["nonce_bits"], p["known_bits"], seed)
            leak = {"nonce_bits": p["nonce_bits"]}
        else:
            d, Q, sigs, m = sign_msb_known(c, p["signatures"], p["known_bits"], seed)
            known = m["known_vals"]
            leak = {}
        leak = {**leak, "known_bits": p["known_bits"], "known_vals": [str(v) for v in known]}
    elif model == "lsb_known":
        d, Q, sigs, m = sign_lsb_known(c, p["signatures"], p["known_bits"], seed)
        leak = {"known_bits": m["known_bits"], "known_vals": [str(v) for v in m["known_vals"]]}
    elif model == "linear":
        A, C = int(p["A"]), int(p["C"])
        d, Q, sigs = _sign_linear_chain(c, A, C, p["signatures"], seed)
        leak = {"A": str(A), "C": str(C)}
    elif model == "low_entropy":
        spec = LowEntropyInstance(
            stem=cfg["id"], model="truncated_nonce", count=p["signatures"], nonce_bits=p["nonce_bits"],
            seed=seed, expected=cfg["expected"]["outcome"],
            source_label=(
                f"synthetic: nonce truncated to its low {p['nonce_bits']} bits (low-entropy nonce), "
                f"section 8.2 config {cfg['id']}"
            ),
        )
        public, truth = build_low_entropy(spec)
        public = {"id": cfg["id"], **public, "model": model, "generator_model": spec.model,
                  "ground_truth": _provenance(cfg, seed)["ground_truth"]}
        return public, truth
    else:
        raise ValueError(f"unknown leak model {model!r}; known: {sorted(LEAK_MODELS)}")
    public = {"id": cfg["id"], "model": model, "curve": cfg["curve"], "public_key": _pub(Q), **leak,
              "signatures": _sig_list(sigs), **_provenance(cfg, seed)}
    # The signers do not hand the nonces back, and they do not have to: k = s⁻¹·(h + r·d) mod n.
    truth = {"d": d, "nonces": [(h + r * d) * pow(s, -1, n) % n for h, r, s in sigs]}
    return public, truth


def build_instance(cfg: dict, out_dir: Path | None = None) -> dict:
    """Build the PUBLIC instance of one configuration and return it.

    The returned dict is the whole public artifact: no private key, no nonce. It is written to
    `out_dir` as `<id>.instance.json` when `out_dir` is given, and to nothing at all otherwise.
    """
    public, _truth = _generate(cfg)
    if out_dir is not None:
        out_dir = Path(out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / f"{cfg['id']}.instance.json").write_text(json.dumps(public, indent=2) + "\n")
    return public


# ---- solving ----


def _ints(values) -> list[int]:
    return [int(v) for v in values]


def solve_instance(cfg: dict, instance: dict) -> dict:
    """Run the existing solver of the configuration's leak model on the public instance.

    The candidate is accepted only after this module checks d·G == Q itself; the solver's own claim is
    not taken as evidence. Returns `outcome` ("recovered" | "not_recovered"), the measured `seconds`
    of the whole solve (verification included) and the solver's JSON-serialisable metadata. The
    candidate key is never returned.
    """
    c = curve_for(cfg["curve"])
    Q = (int(instance["public_key"]["x"]), int(instance["public_key"]["y"]))
    sigs = [(int(s["h"]), int(s["r"]), int(s["s"])) for s in instance["signatures"]]
    model = cfg["leak_model"]
    started = time.perf_counter()
    if model == "window":
        d, meta = recover_window(c, Q, sigs, _ints(instance["high_vals"]), instance["high_bits"],
                                 _ints(instance["low_vals"]), instance["low_bits"])
    elif model == "msb_known":
        d, meta = recover_msb_known(c, Q, sigs, _ints(instance["known_vals"]), instance["known_bits"])
    elif model == "lsb_known":
        d, meta = recover_lsb_known(c, Q, sigs, _ints(instance["known_vals"]), instance["known_bits"])
    elif model == "low_entropy":
        # A nonce bounded by 2^nonce_bits has its top bitlen(n) − nonce_bits bits equal to zero.
        d, meta = recover_msb_known(c, Q, sigs, [0] * len(sigs), c.n.bit_length() - instance["nonce_bits"])
    elif model == "linear":
        A, C = int(instance["A"]), int(instance["C"])
        pairs = [(i, i + 1) for i in range(len(sigs) - 1)]
        if len(sigs) > 2:
            pairs.append((0, len(sigs) - 1))
        candidates = []
        for i, j in pairs:
            a, b = _advance(A, C, c.n, j - i)
            candidates.append(recover_linear(c, Q, sigs[i], sigs[j], a, b)[0])
        agree = len(set(candidates)) == 1
        d = candidates[0] if agree else None
        meta = {"method": "algebraic (not lattice): closed-form from k_{i+1} = A*k_i + C",
                "pairs": len(pairs), "pairs_agree": agree}
    else:
        raise ValueError(f"unknown leak model {model!r}; known: {sorted(LEAK_MODELS)}")
    seconds = time.perf_counter() - started
    verified = d is not None and mul(c, d, c.G) == Q
    return {"outcome": "recovered" if verified else "not_recovered", "verified": verified,
            "seconds": seconds, "solver": LEAK_MODELS[model], "meta": meta}


def run_all(out_dir: Path | None = None) -> list[dict]:
    """Build and solve every configuration; return one result row per configuration."""
    rows = []
    for cfg in BENCHMARKS:
        instance = build_instance(cfg, out_dir)
        result = solve_instance(cfg, instance)
        expected = cfg["expected"]
        rows.append({
            "id": cfg["id"],
            "config": f"{cfg['curve']} / {cfg['leak_model']} / {len(instance['signatures'])} sigs",
            "outcome": result["outcome"],
            "seconds": result["seconds"],
            "expected_outcome": expected["outcome"],
            "expected_seconds": expected["seconds"],
            "matches": result["outcome"] == expected["outcome"],
        })
    return rows


def _table(rows: list[dict]) -> str:
    cells = [("id", "cấu hình", "kết quả", "thời gian (s)")]
    for r in rows:
        verdict = "khớp expected" if r["matches"] else f"KHÔNG khớp (expected {r['expected_outcome']})"
        cells.append((r["id"], r["config"], f"{r['outcome']} ({verdict})",
                      f"{r['seconds']:.3f} (expected {r['expected_seconds']:.3f})"))
    widths = [max(len(row[i]) for row in cells) for i in range(4)]
    return "\n".join("  ".join(cell.ljust(w) for cell, w in zip(row, widths)).rstrip() for row in cells)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Run the six section 8.2 regression configurations.")
    ap.add_argument("--out-dir", type=Path, default=None,
                    help="also write every PUBLIC instance here (default: nothing is written)")
    args = ap.parse_args(argv)
    rows = run_all(args.out_dir)
    print(_table(rows))
    matched = sum(r["matches"] for r in rows)
    print(f"{matched}/{len(rows)} cấu hình khớp expected")
    return 0 if matched == len(rows) else 1


if __name__ == "__main__":
    raise SystemExit(main())
