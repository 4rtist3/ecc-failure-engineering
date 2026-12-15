"""Track F F03: positive and negative controls that prove the method is sensitive enough.

Positive control = the vulnerable target (secret-dependent branch): the two classes must separate
by far more than the timer resolution (~µs vs ~42 ns). Negative control = the constant-time
target: the classes must not separate meaningfully. A delay/signal this large is SYNTHETIC and is
NOT a reproduction of any real CVE — it only calibrates sensitivity.
"""

import statistics

from lab.track_f.collector import collect
from lab.track_f.environment import timer_info


def _medians(target: str, trials: int, scale: int, n_per_class: int = 50) -> tuple[float, float]:
    bits = "01" * n_per_class  # interleaved classes
    rows = collect(target, scale=scale, trials=trials, bits=bits)
    c0 = [r["ns"] for r in rows if r["bit"] == 0]
    c1 = [r["ns"] for r in rows if r["bit"] == 1]
    return statistics.median(c0), statistics.median(c1)


def run_controls(trials: int, scale: int) -> dict:
    p0, p1 = _medians("vuln", trials, scale)
    n0, n1 = _medians("ct", trials, scale)
    res = timer_info()["resolution_ns"]  # after collect(): the probe's own calibration
    pos_sep = abs(p1 - p0)
    neg_sep = abs(n1 - n0)
    return {
        "positive": {"median0_ns": p0, "median1_ns": p1, "separation_ns": pos_sep},
        "negative": {"median0_ns": n0, "median1_ns": n1, "separation_ns": neg_sep},
        "resolution_ns": res,
        "sensitive": pos_sep > 10 * res,
        "label": "synthetic (not a real CVE reproduction)",
    }
