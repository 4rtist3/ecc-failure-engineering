"""Track E E05 sweep: measure HNP success rate across a pre-committed grid of (curve, bias,
sample count), over several seeds, with a 95% Wilson confidence interval. Every trial is kept —
including failures and the config with too few signatures — so the rate is not cherry-picked.
"""

import json

from lab.common.paths import new_run_dir
from datetime import UTC, datetime
from pathlib import Path

from lab.common.curves import load_d1
from lab.common.stats import wilson_interval
from lab.track_e.hnp import biased_signatures, recover_msb

# Fixed BEFORE running (E05): an easy config and a too-few-signatures config on a toy curve.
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
    rows = []
    for seed in seeds:
        d, Q, sigs = biased_signatures(c, par.samples, par.zero_msb_bits, seed)
        # recover_msb returns (d | None, meta): the candidate is the FIRST element.
        cand, _meta = recover_msb(c, Q, sigs, zero_msb_bits=ATTACK_ZERO_MSB_BITS)
        claimed = cand is not None
        try:
            verified = claimed and 0 < int(cand) < c.n and mul(c, int(cand), c.G) == Q
        except (TypeError, ValueError) as exc:  # a malformed candidate is a failed recovery, not a crash
            verified = False
            _meta = {**(_meta or {}), "verification_error": f"{type(exc).__name__}: {exc}"}
        rows.append({"seed": seed, "solver_claimed": claimed, "verified": verified})
    out = {"profile": profile, "signer": {"nonce": par.nonce, "zero_msb_bits": par.zero_msb_bits, "curve": par.curve, "samples": par.samples},
           "attack": {"zero_msb_bits_assumed": ATTACK_ZERO_MSB_BITS, "solver": "HNP + LLL (recover_msb)"},
           "seeds": seeds, "recovered": sum(r["verified"] for r in rows), "trials": len(rows),
           "success_rate": (sum(r["verified"] for r in rows) / len(rows)) if rows else 0.0, "rows": rows, "failures_kept": True,
           # a claim the independent check rejects is kept and counted: it is evidence, not noise
           "claims_rejected": sum(r["solver_claimed"] and not r["verified"] for r in rows)}
    if runs_root is not None:
        out_dir = new_run_dir(runs_root / "track-e")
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
            "success_rate": successes / len(seeds),
            "ci_low": round(lo, 4),
            "ci_high": round(hi, 4),
            "failures_kept": True,
        })
    if runs_root is not None:
        out_dir = new_run_dir(runs_root / "track-e")
        (out_dir / "sweep.json").write_text(json.dumps({"seeds": seeds, "rows": rows}, indent=2) + "\n")
    return rows


if __name__ == "__main__":
    from lab.common.environment import REPO_ROOT

    print(json.dumps(sweep(list(range(1, 11)), REPO_ROOT / "runs"), indent=2))
