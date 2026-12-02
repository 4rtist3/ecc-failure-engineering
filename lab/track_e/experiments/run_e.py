"""Track E E05 sweep: measure HNP success rate across a pre-committed grid of (curve, bias,
sample count), over several seeds, with a 95% Wilson confidence interval. Every trial is kept —
including failures and the config with too few signatures — so the rate is not cherry-picked.
"""

import json
from datetime import UTC, datetime
from pathlib import Path

from lab.common.curves import load_d1
from lab.common.stats import wilson_interval
from lab.track_e.hnp import biased_signatures, recover_msb

# Fixed BEFORE running (E05): an easy config and a too-few-signatures config on a toy curve.
GRID = [
    {"curve": "toy32", "zero_msb_bits": 8, "count": 6},   # easy: recovers
    {"curve": "toy32", "zero_msb_bits": 8, "count": 4},   # hard: too few signatures
    {"curve": "toy32", "zero_msb_bits": 6, "count": 8},   # more leaked bits
]


def _trial(cfg, seed) -> bool:
    c = load_d1()[cfg["curve"]]
    d, Q, sigs = biased_signatures(c, cfg["count"], cfg["zero_msb_bits"], seed)
    found, _ = recover_msb(c, Q, sigs, zero_msb_bits=cfg["zero_msb_bits"])
    return found == d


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
        out_dir = runs_root / "track-e" / datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "sweep.json").write_text(json.dumps({"seeds": seeds, "rows": rows}, indent=2) + "\n")
    return rows


if __name__ == "__main__":
    from lab.common.environment import REPO_ROOT

    print(json.dumps(sweep(list(range(1, 11)), REPO_ROOT / "runs"), indent=2))
