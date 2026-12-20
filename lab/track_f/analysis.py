"""Track F F05: leakage analysis — effect size + confidence interval first, p-value secondary.

Detection is decided by the bootstrap CI of the class median difference excluding 0 AND the
difference exceeding the timer resolution; the Mann–Whitney p-value is reported but never the sole
criterion. A null result keeps a sensitivity limit (we do NOT conclude "no leakage" from p>0.05).

FP/FN are the HELD-OUT rates of `lab.track_f.holdout`: the threshold is fitted on the first half of
the run and every rate is scored on the second half, so no reported rate is in-sample.
"""

import statistics

from lab.common.stats import bootstrap_diff_ci, mann_whitney_u
from lab.track_f.environment import timer_info
from lab.track_f.holdout import heldout_report


def _mad(xs: list[float]) -> float:
    m = statistics.median(xs)
    return statistics.median([abs(x - m) for x in xs]) or 1.0


def analyze(traces: list[dict], seed: int = 1) -> dict:
    res = timer_info()["resolution_ns"]
    c0 = [t["ns"] for t in traces if t["bit"] == 0 and not t.get("error")]
    c1 = [t["ns"] for t in traces if t["bit"] == 1 and not t.get("error")]
    m0, m1 = statistics.median(c0), statistics.median(c1)
    diff = m1 - m0
    effect = abs(diff) / _mad(c0 + c1)
    # bootstrap CI of the median difference (two independent class resamples per iteration)
    ci = bootstrap_diff_ci(c1, c0, stat="median", iters=1000, seed=seed)
    _, p = mann_whitney_u(c0, c1)
    # Require the CI of the median difference to exclude 0 AND the difference to exceed TWO timer
    # ticks, so a 1–2 tick (≤~83 ns) scheduler artifact on a loaded host cannot false-positive.
    detected = (ci[0] > 0 or ci[1] < 0) and abs(diff) > 2 * res
    labeled = heldout_report(traces, mode="labeled_train")
    out = {
        "median0_ns": m0, "median1_ns": m1, "median_diff_ns": diff,
        "effect_size": effect, "ci_median_diff": list(ci), "mann_whitney_p": p,
        "detected": detected,
        # Same three keys as before; the rates are now scored on the held-out half only. `evaluated` /
        # `reason` come straight from the held-out report so a reader can see whether anything was
        # actually scored and why not (a rate over an empty set is never printed without them).
        "fp_fn": {k: labeled.get(k) for k in (
            "threshold_ns", "false_positive_rate", "false_negative_rate", "accuracy",
            "n_train", "n_holdout", "split", "holdout_labels_used_for_threshold",
            "evaluated", "reason")}
        | {"threshold_mode": "labeled_train (train labels only)"},
        # The attacker's own threshold: fitted on the train half WITHOUT any label.
        "holdout": heldout_report(traces, mode="unlabeled"),
        "n0": len(c0), "n1": len(c1),
        "ci_also_reported_not_only_p": True,
    }
    if not detected:
        out["sensitivity_limit_ns"] = max(res, abs(ci[1] - ci[0]))
    return out
