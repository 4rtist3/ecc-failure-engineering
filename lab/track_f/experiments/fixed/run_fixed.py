"""Track F F07: re-test the FIXED (constant-time) build on the same host/budget and report two
independent levels — leakage detection and key recovery — separately. A null detection is NOT
"no leakage": we keep a sensitivity limit and note that p>0.05 does not prove absence. Synthetic.
"""

from lab.track_f.analysis import analyze
from lab.track_f.collector import collect
from lab.track_f.environment import timer_info


def retest(trials: int, scale: int, n_per_class: int = 60) -> dict:
    rows = collect("ct", scale=scale, trials=trials, bits="01" * n_per_class)
    a = analyze(rows)
    detected = a["detected"]
    return {
        "leakage_detection": "detected" if detected else "not_detected",
        "key_recovery": "not_attempted",  # no validated leak → translator gate stays closed
        "sensitivity_limit_ns": a.get("sensitivity_limit_ns", timer_info()["resolution_ns"]),
        "effect_size": a["effect_size"],
        "ci_median_diff": a["ci_median_diff"],
        "note": "p>0.05 does not prove the absence of leakage; bounded by timer resolution and trial count",
        "label": "synthetic constant-time build (not a real-CVE host measurement)",
    }
