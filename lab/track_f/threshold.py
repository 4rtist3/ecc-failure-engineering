"""Track F: the ONE definition of the attacker-side timing threshold.

`unlabeled_threshold` fits a 1-D two-cluster split on timing values ALONE (no truth labels): a
deterministic median split refined by Lloyd iterations, returning the midpoint between the two
cluster medians. It lives in its own module (no solver / no fpylll import) so that the analysis and
the held-out report use exactly the threshold the translator's HNP gate uses.

`VALIDATION_THRESHOLD` is the holdout accuracy the translator requires before it will call a timing
channel a `nonce_msb` leak (kept here for the same reason).
"""

import statistics

#: holdout accuracy the leak must reach before the HNP gate opens (translator.identify_leak).
VALIDATION_THRESHOLD = 0.9


def unlabeled_threshold(values: list[float], iters: int = 20) -> float:
    """Two-cluster 1-D split from timings ONLY (no truth labels): deterministic median split refined by
    Lloyd iterations; returns the midpoint between the two cluster medians.

    The threshold is recomputed from the FINAL partition, so a run that ends on `iters` (or any loop
    that stops moving) cannot return the midpoint of the partition before the last update.
    """
    mid = statistics.median(values)
    lo = [v for v in values if v < mid] or [mid]
    hi = [v for v in values if v >= mid] or [mid]
    for _ in range(iters):
        thr = (statistics.median(lo) + statistics.median(hi)) / 2.0
        new_lo = [v for v in values if v < thr]
        new_hi = [v for v in values if v >= thr]
        if not new_lo or not new_hi:
            break
        lo, hi = new_lo, new_hi
    return (statistics.median(lo) + statistics.median(hi)) / 2.0
