"""D8 — low-entropy / weak-PRNG nonce instances (independent-review item 1.b).

The committed D8 corpus is a set of ctf-style nonce-leak challenges written by
`lab/track_e/ctf_corpus.py` (msb_known / lsb_known / window / linear). This module ADDS a second
family, generated independently so the four existing files keep their shape byte for byte:

  positive (solvable by the existing HNP solver, `lab/track_e/leak_models.recover_msb_known`)
    prng_lcg_public        nonce = full 64-bit state of an LCG with PUBLIC parameters (A, C, 2^64)
    prng_mt19937           nonce = one 32-bit word of MT19937 (`random.Random`)
    truncated_nonce        nonce = low 32 bits of an otherwise full-width nonce
  negative controls (the solver must NOT recover anything)
    prng_mt19937_full_width  weak PRNG, but full-width 256-bit output: weak generator != low entropy
    csprng_rfc6979           RFC 6979 deterministic nonces: the correct implementation

Every instance publishes only what an attacker legitimately has: the public key, the signatures and
the PUBLIC parameters of the instance (generator kind/parameters, output width). The private key d,
the nonces and the generator-side seed NEVER leave this module; `build_instance` returns them in
memory so a test can assert that they are absent from the file on disk, and a claimed key is checked
the only honest way — d·G == Q.

Root cause differs per instance, the HNP model does not: a nonce bounded by 2^w means the top
`bitlen(n) - w` bits are known to be zero, which is exactly `recover_msb_known(..., known_bits=bitlen(n)-w)`
with all known values zero. Recovering the MT19937 state itself is a different attack and is NOT
claimed here.
"""

import argparse
import hashlib
import json
import random
from dataclasses import dataclass
from pathlib import Path

from lab.common.curves import load_d1
from lab.common.ec import mul

ROOT = Path(__file__).resolve().parents[2]
OUT_DIR = ROOT / "data" / "public-corpus" / "D8"
CURVE = "secp256k1"

#: Public LCG parameters of the `prng_lcg_public` instance (the classic 64-bit LCG constants).
LCG_A = 6364136223846793005
LCG_C = 1442695040888963407
LCG_MODULUS = 1 << 64


@dataclass(frozen=True)
class Instance:
    """One published challenge. `seed` is a generator-side input and is never written."""

    stem: str
    model: str
    count: int
    nonce_bits: int
    seed: int
    expected: str  # "recovered" | "no_recovery"
    control: str | None = None
    source_label: str = ""


#: (stem, model, signatures, nonce bits, seed, expected outcome, control, source label)
INSTANCES: tuple[Instance, ...] = (
    Instance("prng_lcg_public", "prng_lcg_public", 12, 64, 20261101, "recovered",
             source_label="synthetic: nonce = full 64-bit state of an LCG whose parameters A, C and modulus are public"),
    Instance("prng_mt19937", "prng_mt19937", 8, 32, 20261102, "recovered",
             source_label="synthetic: nonce = one 32-bit word of MT19937 (Python random.Random); generator state withheld"),
    Instance("truncated_nonce", "truncated_nonce", 8, 32, 20261103, "recovered",
             source_label="synthetic: nonce truncated to its low 32 bits (low-entropy nonce)"),
    Instance("prng_mt19937_full_width", "prng_mt19937_full_width", 12, 256, 20261104, "no_recovery",
             control="negative_full_width_output",
             source_label="synthetic negative control: weak PRNG (MT19937) but full-width 256-bit nonce"),
    Instance("csprng_rfc6979", "csprng_rfc6979", 12, 256, 20261105, "no_recovery",
             control="negative_csprng",
             source_label="synthetic negative control: RFC 6979 deterministic nonces (full entropy, no bias)"),
)

#: Public generator description per model — the only PRNG detail an attacker is given.
PUBLIC_PRNG: dict[str, dict[str, str]] = {
    "prng_lcg_public": {"kind": "lcg", "A": str(LCG_A), "C": str(LCG_C),
                        "modulus": str(LCG_MODULUS), "output": "full_state"},
    "prng_mt19937": {"kind": "mt19937", "output": "one_32bit_word"},
    "truncated_nonce": {"kind": "truncated_full_width_nonce", "output": "low_bits"},
    "prng_mt19937_full_width": {"kind": "mt19937", "output": "eight_32bit_words_256bit"},
    "csprng_rfc6979": {"kind": "rfc6979_hmac_drbg", "output": "full_width"},
}


def _h(msg: bytes, n: int) -> int:
    """Message hash reduced to the leftmost bitlen(n) bits — same convention as the other D8 files."""
    e = int.from_bytes(hashlib.sha256(msg).digest(), "big")
    return e >> max(0, 256 - n.bit_length())


def _nonce_source(spec: Instance, rng: random.Random, d: int, n: int):
    """Return f(h) -> k, the nonce this instance's signer would use for message hash h."""
    if spec.model == "prng_lcg_public":
        state = rng.randrange(1, LCG_MODULUS)

        def next_k(_h: int) -> int:
            nonlocal state
            state = (LCG_A * state + LCG_C) % LCG_MODULUS
            while not state:  # a zero nonce has no inverse: step on
                state = (LCG_A * state + LCG_C) % LCG_MODULUS
            return state

        return next_k
    if spec.model == "prng_mt19937":
        def next_k(_h: int) -> int:
            k = rng.getrandbits(32)
            while not k:
                k = rng.getrandbits(32)
            return k

        return next_k
    if spec.model == "truncated_nonce":
        mask = (1 << spec.nonce_bits) - 1

        def next_k(_h: int) -> int:
            k = rng.randrange(1, n) & mask
            while not k:
                k = rng.randrange(1, n) & mask
            return k

        return next_k
    if spec.model == "prng_mt19937_full_width":
        def next_k(_h: int) -> int:
            return int.from_bytes(bytes(rng.getrandbits(8) for _ in range(32)), "big") % (n - 1) + 1

        return next_k
    if spec.model == "csprng_rfc6979":
        from lab.common.ecdsa import rfc6979_k

        return lambda h: rfc6979_k(d, h, n, hashlib.sha256)
    raise ValueError(f"unknown D8 model {spec.model!r}")


def build_instance(spec: Instance) -> tuple[dict, dict]:
    """Return (public artifact, withheld truth). Only `public` is ever written to disk."""
    c = load_d1()[CURVE]
    n = c.n
    rng = random.Random(spec.seed)
    d = rng.randrange(1, n)
    Q = mul(c, d, c.G)
    next_k = _nonce_source(spec, rng, d, n)
    sigs: list[tuple[int, int, int]] = []
    nonces: list[int] = []
    i = 0
    while len(sigs) < spec.count:
        h = _h(f"{spec.stem}-{i}".encode(), n)
        i += 1
        k = next_k(h)
        R = mul(c, k, c.G)
        if R is None:
            continue
        r = R[0] % n
        s = pow(k, -1, n) * (h + r * d) % n
        if not (r and s):
            continue
        sigs.append((h, r, s))
        nonces.append(k)
    assert mul(c, d, c.G) == Q  # ground truth stays in memory only

    zero_bits = n.bit_length() - spec.nonce_bits
    public = {
        "model": spec.model,
        "curve": CURVE,
        "source_type": "synthetic",
        "source_label": spec.source_label,
        "public_key": {"x": str(Q[0]), "y": str(Q[1])},
        "nonce_bits": spec.nonce_bits,
        "prng": PUBLIC_PRNG[spec.model],
        "signatures": [{"h": str(h), "r": str(r), "s": str(s)} for h, r, s in sigs],
        "expected_solver_outcome": (
            f"recovered by HNP with bound 2^{spec.nonce_bits} "
            f"(lab.track_e.leak_models.recover_msb_known, known_bits={zero_bits}, known_vals all zero)"
            if spec.expected == "recovered"
            else f"no_recovery (HNP bound 2^{spec.nonce_bits} = full nonce width: the leak assumption is false)"
        ),
        "ground_truth": "withheld (private key, nonces and generation seed are not published); "
                        "verify a claimed key by dG == Q",
    }
    if spec.control:
        public["control"] = spec.control
    truth = {"d": d, "nonces": nonces, "seed": spec.seed}
    return public, truth


def build(out_dir: Path = OUT_DIR) -> list[Path]:
    """Write every instance's PUBLIC artifact (never the truth) and return the written paths."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = []
    for spec in INSTANCES:
        public, _truth = build_instance(spec)
        path = out_dir / f"{spec.stem}.json"
        path.write_text(json.dumps(public, indent=2) + "\n")
        paths.append(path)
    return paths


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out-dir", type=Path, default=OUT_DIR)
    args = ap.parse_args()
    for p in build(args.out_dir):
        print(p)
