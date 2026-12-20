"""Track F F07: re-test the FIXED (constant-time) build on the same host/budget and report two
independent levels — leakage detection and key recovery — separately. A null detection is NOT
"no leakage": we keep a sensitivity limit and note that p>0.05 does not prove absence. Synthetic.

The traces are collected with the SAME policy as F04 (balanced classes shuffled from the public seed,
1:1 row/bit alignment check, `ns<=0` exclusion), so the null block is comparable with the vuln/ct
blocks that sit next to it in one evidence run.
"""

from lab.track_f.analysis import analyze
from lab.track_f.experiments.collect_run import _balanced_bits, collect_aligned


def retest(trials: int, scale: int, n_per_class: int = 60, seed: int = 1) -> dict:
    """`seed` is the public reproducibility provenance of the class order (same default as F04)."""
    bits = _balanced_bits(n_per_class, seed)
    rows, _ = collect_aligned("ct", scale=scale, trials=trials, bits=bits)
    a = analyze(rows)
    detected = a["detected"]
    return {
        "leakage_detection": "detected" if detected else "not_detected",
        "key_recovery": "not_attempted",  # no validated leak → translator gate stays closed
        # Only a NULL result has a sensitivity limit, and `analyze` sets it exactly when nothing was
        # detected. A detected run must not be stamped with the timer resolution, which is not a
        # sensitivity limit at all — hence `None` here.
        "sensitivity_limit_ns": a.get("sensitivity_limit_ns"),
        "effect_size": a["effect_size"],
        "ci_median_diff": a["ci_median_diff"],
        "note": "p>0.05 does not prove the absence of leakage; bounded by timer resolution and trial count",
        "label": "synthetic constant-time build (not a real-CVE host measurement)",
    }
