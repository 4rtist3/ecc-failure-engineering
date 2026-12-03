"""Track F F05: leakage analysis — effect size + confidence interval first, p-value secondary.

Detection is decided by the bootstrap CI of the class median difference excluding 0 AND the
difference exceeding the timer resolution; the Mann–Whitney p-value is reported but never the sole
criterion. A null result keeps a sensitivity limit (we do NOT conclude "no leakage" from p>0.05).
"""

import statistics

from lab.common.stats import bootstrap_ci, mann_whitney_u
from lab.track_f.environment import timer_info


def _mad(xs: list[float]) -> float:
    m = statistics.median(xs)
    return statistics.median([abs(x - m) for x in xs]) or 1.0


def _fp_fn(c0: list[float], c1: list[float]) -> dict:
    half = len(c0) // 2
    thr = (statistics.median(c0[:half]) + statistics.median(c1[:half])) / 2
    hi_is_1 = statistics.median(c1[:half]) >= statistics.median(c0[:half])
    ho0, ho1 = c0[half:], c1[half:]
    fp = sum((v >= thr) == hi_is_1 for v in ho0) / max(1, len(ho0))
    fn = sum((v < thr) == hi_is_1 for v in ho1) / max(1, len(ho1))
    return {"threshold_ns": thr, "false_positive_rate": fp, "false_negative_rate": fn}


def analyze(traces: list[dict], seed: int = 1) -> dict:
    res = timer_info()["resolution_ns"]
    c0 = [t["ns"] for t in traces if t["bit"] == 0 and not t.get("error")]
    c1 = [t["ns"] for t in traces if t["bit"] == 1 and not t.get("error")]
    m0, m1 = statistics.median(c0), statistics.median(c1)
    diff = m1 - m0
    effect = abs(diff) / _mad(c0 + c1)
    # bootstrap CI of the median difference
    import random
    rng = random.Random(seed)
    diffs = sorted(
        statistics.median(rng.choices(c1, k=len(c1))) - statistics.median(rng.choices(c0, k=len(c0)))
        for _ in range(1000)
    )
    ci = (diffs[25], diffs[974])
    _, p = mann_whitney_u(c0, c1)
    # Require the CI of the median difference to exclude 0 AND the difference to exceed TWO timer
    # ticks, so a 1–2 tick (≤~83 ns) scheduler artifact on a loaded host cannot false-positive.
    detected = (ci[0] > 0 or ci[1] < 0) and abs(diff) > 2 * res
    out = {
        "median0_ns": m0, "median1_ns": m1, "median_diff_ns": diff,
        "effect_size": effect, "ci_median_diff": list(ci), "mann_whitney_p": p,
        "detected": detected, "fp_fn": _fp_fn(c0, c1), "n0": len(c0), "n1": len(c1),
        "ci_also_reported_not_only_p": True,
    }
    if not detected:
        out["sensitivity_limit_ns"] = max(res, abs(ci[1] - ci[0]))
    return out
