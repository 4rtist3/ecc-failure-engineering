"""Track E E05 sweep: measure HNP success rate across a grid of (curve, bias, sample count), over
several seeds, with a 95% Wilson confidence interval. The E05 rows of the grid were fixed before
running; the Track E+ rows were added later (see GRID). Every trial is kept — including failures
and the config with too few signatures — so the rate is not cherry-picked.
"""

import json
from pathlib import Path

from lab.common.curves import load_d1
from lab.common.paths import new_run_dir
from lab.common.stats import wilson_interval
from lab.track_e.hnp import biased_signatures, recover_msb

# Fixed BEFORE running (E05): the three toy32 rows — an easy config, a too-few-signatures config and a
# more-leaked-bits config on a toy curve. The four secp256k1 rows are NOT part of that E05 pre-commit:
# they were added later by Track E+ and re-tuned to a small 8-bit leak (commit 3947d86), see below.
GRID = [
    {"model": "msb_zero", "curve": "toy32", "zero_msb_bits": 8, "count": 6},   # easy: recovers
    {"model": "msb_zero", "curve": "toy32", "zero_msb_bits": 8, "count": 4},   # hard: too few
    {"model": "msb_zero", "curve": "toy32", "zero_msb_bits": 6, "count": 8},   # more leaked bits
    # Track E+ leak models on a real curve (secp256k1): a SMALL leak, 8 known nonce bits per signature
    # (248 of 256 bits stay hidden). The attack must aggregate ~256/8 signatures, so N matters:
    # 24 sigs carry 192 bits < 256 (too few), 40 sigs carry 320 bits (enough).
    {"model": "msb_known", "curve": "secp256k1", "known_bits": 8, "count": 24},
    {"model": "msb_known", "curve": "secp256k1", "known_bits": 8, "count": 40},
    {"model": "lsb_known", "curve": "secp256k1", "known_bits": 8, "count": 24},
    {"model": "lsb_known", "curve": "secp256k1", "known_bits": 8, "count": 40},
]


def _trial(cfg, seed) -> bool:
    from lab.track_e.leak_models import (
        recover_lsb_known, recover_msb_known, sign_lsb_known, sign_msb_known,
    )

    c = load_d1()[cfg["curve"]]
    model = cfg.get("model", "msb_zero")
    if model == "msb_zero":
        d, Q, sigs = biased_signatures(c, cfg["count"], cfg["zero_msb_bits"], seed)
        found, _ = recover_msb(c, Q, sigs, zero_msb_bits=cfg["zero_msb_bits"])
    elif model == "msb_known":
        d, Q, sigs, meta = sign_msb_known(c, cfg["count"], cfg["known_bits"], seed)
        found, _ = recover_msb_known(c, Q, sigs, meta["known_vals"], meta["known_bits"])
    elif model == "lsb_known":
        d, Q, sigs, meta = sign_lsb_known(c, cfg["count"], cfg["known_bits"], seed)
        found, _ = recover_lsb_known(c, Q, sigs, meta["known_vals"], meta["known_bits"])
    else:
        raise ValueError(f"unknown sweep model: {model}")
    return found == d


# The attack's assumption is fixed and profile-independent: "top 8 nonce bits are zero".
# E_nonce_bias.yaml makes that true (signer.nonce=msb_zero, 8 bits); fixed.yaml makes it false.
ATTACK_ZERO_MSB_BITS = 8


def run_profile(profile: str, seeds: list[int], runs_root: Path | None = None) -> dict:
    """Sign with the profile's signer, then replay the SAME HNP attack on both profiles.
    A recovery counts only when the independent check d·G == Q holds (never the solver's claim)."""
    from lab.common.curves import load_d1
    from lab.common.ec import mul
    from lab.common.faults import load_profile

    par = load_profile(profile).signer
    c = load_d1()[par.curve]
    if par.nonce == "deterministic":
        from lab.track_e.experiments.fixed.run_fixed import deterministic_signatures

        signer_impl = "rfc6979"
        sign = lambda seed: deterministic_signatures(c, par.samples, seed)
    else:
        signer_impl = f"biased_{par.nonce}"
        sign = lambda seed: biased_signatures(c, par.samples, par.zero_msb_bits, seed)
    rows = []
    for seed in seeds:
        d, Q, sigs = sign(seed)
        # recover_msb returns (d | None, meta): the candidate is the FIRST element.
        cand, _meta = recover_msb(c, Q, sigs, zero_msb_bits=ATTACK_ZERO_MSB_BITS)
        claimed = cand is not None
        row = {"seed": seed, "solver_claimed": claimed, "verified": False}
        try:
            row["verified"] = claimed and 0 < int(cand) < c.n and mul(c, int(cand), c.G) == Q
        except (TypeError, ValueError) as exc:  # a malformed candidate is a failed recovery, not a crash
            # Keep WHY the independent check could not be carried out: a claim that is rejected in the
            # evidence must carry its reason, not just `verified: false`.
            row["verification_error"] = f"{type(exc).__name__}: {exc}"
        rows.append(row)
    out = {"profile": profile, "signer": {"implementation": signer_impl, "nonce": par.nonce,
                                           "zero_msb_bits": par.zero_msb_bits, "curve": par.curve, "samples": par.samples},
           "attack": {"zero_msb_bits_assumed": ATTACK_ZERO_MSB_BITS, "solver": "HNP + LLL (recover_msb)"},
           "seeds": seeds, "recovered": sum(r["verified"] for r in rows), "trials": len(rows),
           "success_rate": (sum(r["verified"] for r in rows) / len(rows)) if rows else 0.0, "rows": rows, "failures_kept": True,
           # a claim the independent check rejects is kept and counted: it is evidence, not noise
           "claims_rejected": sum(r["solver_claimed"] and not r["verified"] for r in rows)}
    if runs_root is not None:
        out_dir = new_run_dir(runs_root / "track-e")
        out["run_dir"] = str(out_dir)  # set BEFORE writing, so the artifact on disk and the returned dict agree
        (out_dir / "sweep.json").write_text(json.dumps(out, indent=2) + "\n")
    return out


def sweep(seeds: list[int], runs_root: Path | None = None) -> list[dict]:
    rows = []
    for cfg in GRID:
        successes = sum(_trial(cfg, s) for s in seeds)
        lo, hi = wilson_interval(successes, len(seeds))
        rows.append({
            "config": cfg,
            "trials": len(seeds),
            "successes": successes,
            # no seeds = no trials: the rate is 0.0 and the Wilson interval is the full (0, 1), same
            # convention as run_profile; the CLI refuses --seeds < 1 so this is only reachable via the API
            "success_rate": successes / len(seeds) if seeds else 0.0,
            "ci_low": round(lo, 4),
            "ci_high": round(hi, 4),
            "failures_kept": True,
        })
    if runs_root is not None:
        out_dir = new_run_dir(runs_root / "track-e")
        (out_dir / "sweep.json").write_text(json.dumps({"seeds": seeds, "rows": rows}, indent=2) + "\n")
    return rows


# P-521 with PuTTY's 9 zero top nonce bits: each signature leaks ~9 bits, so the information-theoretic
# bound is ~521/9 ≈ 58 signatures. The grid spans it AND the practical LLL threshold (~68-76), so the curve crosses 0 -> 1.
# These 11 values are exactly what the COMMITTED sweep ran with
# (evidence/track-e/20261219T034636Z/sweep_n.json): `--sweep-n` without `--ns` reproduces that artifact.
P521_ZERO_MSB_BITS = 9
P521_N_GRID = [24, 32, 40, 48, 56, 60, 64, 68, 72, 76, 80]


def _trial_p521(n_sigs: int, seed: int) -> bool:
    from lab.common.ec import mul
    from lab.track_e.lattice import hnp_from_msb, recover_hnp

    c = load_d1()["P-521"]
    d, Q, sigs = biased_signatures(c, n_sigs, P521_ZERO_MSB_BITS, seed)
    t, a, B = hnp_from_msb(c, sigs, P521_ZERO_MSB_BITS)
    cand, _ = recover_hnp(c, Q, t, a, B, recenter=True)
    return cand is not None and cand == d and mul(c, cand, c.G) == Q  # independent d·G == Q check


def sweep_rows(values, trial, seeds, key: str) -> list[dict]:
    """Shared sweep-row builder: {key, trials, recovered, rate, ci_low, ci_high} (Wilson 95%).
    Reused by the Track D query-budget sweep so the CI math lives in one place (lab.common.stats)."""
    rows = []
    for v in values:
        recovered = sum(bool(trial(v, s)) for s in seeds)
        lo, hi = wilson_interval(recovered, len(seeds))
        rows.append({key: v, "trials": len(seeds), "recovered": recovered,
                     "rate": recovered / len(seeds) if seeds else 0.0,  # zero trials: 0.0, CI is the full (0, 1)
                     "ci_low": round(lo, 4), "ci_high": round(hi, 4)})
    return rows


def sweep_n_p521(seeds: list[int], runs_root: Path | None = None, ns: list[int] | None = None) -> list[dict]:
    rows = sweep_rows(ns or P521_N_GRID, _trial_p521, seeds, "N")
    if runs_root is not None:
        out_dir = new_run_dir(runs_root / "track-e")
        (out_dir / "sweep_n.json").write_text(json.dumps(
            {"curve": "P-521", "zero_msb_bits": P521_ZERO_MSB_BITS, "seeds": seeds, "rows": rows}, indent=2) + "\n")
    return rows


def _seeds_arg(text: str) -> int:
    """argparse `type` for --seeds: a positive integer (the rate of every row is successes / len(seeds))."""
    import argparse

    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not an integer: {text!r}") from None
    if value < 1:
        raise argparse.ArgumentTypeError(f"must be >= 1, got {value}")
    return value


def _ns_arg(text: str) -> list[int] | None:
    """argparse `type` for --ns: "24,32,40" -> [24, 32, 40]; the empty string -> None (use P521_N_GRID)."""
    import argparse

    try:
        ns = [int(x) for x in text.split(",") if x.strip()]
    except ValueError:
        raise argparse.ArgumentTypeError(
            f"expected comma-separated integers, got {text!r}") from None
    return ns or None


def main(argv=None) -> int:
    """CLI entry point. Default = the E05 grid sweep (unchanged); `--sweep-n` = the P-521 success-vs-N sweep.

    `python -m lab.track_e.experiments.run_e --sweep-n --seeds 10 --ns 24,32,40,48,56,60,64,68,72,76,80`
    writes runs/track-e/<stamp>/sweep_n.json — the artifact `lab.reporting.charts` turns into
    track-e-success-vs-n.png. `--ns` is optional: without it the pre-committed P521_N_GRID is used.
    """
    import argparse

    from lab.common.environment import REPO_ROOT

    ap = argparse.ArgumentParser(prog="python -m lab.track_e.experiments.run_e")
    ap.add_argument("--sweep-n", action="store_true",
                    help="P-521 success-vs-N sweep (writes sweep_n.json) instead of the E05 grid sweep")
    ap.add_argument("--seeds", type=_seeds_arg, default=10, help="public seeds 1..SEEDS (default 10, must be >= 1)")
    ap.add_argument("--ns", type=_ns_arg, default=None,
                    help="comma-separated N values for --sweep-n (default: P521_N_GRID)")
    ap.add_argument("--runs-root", type=Path, default=REPO_ROOT / "runs",
                    help="where evidence goes (default: <repo>/runs)")
    args = ap.parse_args(argv)
    seeds = list(range(1, args.seeds + 1))
    if args.sweep_n:
        rows = sweep_n_p521(seeds, args.runs_root, ns=args.ns)
    else:
        rows = sweep(seeds, args.runs_root)
    print(json.dumps(rows, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
