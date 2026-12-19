"""Small statistics helpers (pure Python, no numpy/scipy)."""

import math


def wilson_interval(successes: int, trials: int, z: float = 1.96) -> tuple[float, float]:
    """Wilson score confidence interval for a binomial proportion. Returns (low, high) in [0,1].

    Degrades to the full interval (0,1) for zero trials. Default z=1.96 is ~95%.
    """
    if trials <= 0:
        return 0.0, 1.0
    p = successes / trials
    z2 = z * z
    denom = 1 + z2 / trials
    center = (p + z2 / (2 * trials)) / denom
    half = (z / denom) * math.sqrt(p * (1 - p) / trials + z2 / (4 * trials * trials))
    return max(0.0, center - half), min(1.0, center + half)


def _normal_sf(z: float) -> float:
    """Upper-tail standard-normal survival function via erfc."""
    return 0.5 * math.erfc(z / math.sqrt(2))


def mann_whitney_u(a: list[float], b: list[float]) -> tuple[float, float]:
    """Mann–Whitney U (two-sided), tie-corrected variance + continuity correction. Returns (U, p).

    Discrete timing traces (41.67 ns multiples) produce heavy ties, so the variance includes the
    Σ(t³−t) tie correction; without it p would be conservative (too large).

    The p-value is the NORMAL APPROXIMATION: it is meant for the Track F sample sizes (hundreds of
    traces per class) and is not an exact permutation test for a handful of observations.
    """
    if not a or not b:
        raise ValueError("mann_whitney_u needs at least one observation per sample")
    n1, n2 = len(a), len(b)
    n = n1 + n2
    combined = sorted([(v, 0) for v in a] + [(v, 1) for v in b])
    ranks = [0.0] * n
    tie_terms = 0  # Σ(t_k^3 - t_k) over tie groups of size t_k
    i = 0
    while i < n:
        j = i
        while j + 1 < n and combined[j + 1][0] == combined[i][0]:
            j += 1
        avg = (i + j) / 2 + 1  # 1-based average rank for ties
        for k in range(i, j + 1):
            ranks[k] = avg
        t = j - i + 1
        tie_terms += t * t * t - t
        i = j + 1
    r1 = sum(ranks[k] for k in range(n) if combined[k][1] == 0)
    u1 = r1 - n1 * (n1 + 1) / 2
    u2 = n1 * n2 - u1
    u = min(u1, u2)
    mu = n1 * n2 / 2
    var = (n1 * n2 / 12) * ((n + 1) - tie_terms / (n * (n - 1))) if n > 1 else 0.0
    if var <= 0:
        return u, 1.0
    z = (abs(u - mu) - 0.5) / math.sqrt(var)  # continuity-corrected
    z = max(0.0, z)
    return u, min(1.0, 2 * _normal_sf(z))


def _quantile_pair(vals: list[float], z_level: float) -> tuple[float, float]:
    """Lower/upper percentile of a SORTED bootstrap sample — the one quantile rule of the lab.

    The two indices are mirror images (`hi = n - 1 - lo`), so the same number of resamples is
    trimmed from each tail and no index can leave the sample, whatever `z_level` is.
    """
    if not vals:
        raise ValueError("no bootstrap values to take quantiles of")
    if not 0.0 < z_level < 1.0:
        raise ValueError(f"z_level must be in (0, 1), got {z_level}")
    n = len(vals)
    lo = min(n - 1, max(0, int((1 - z_level) / 2 * n)))
    return vals[lo], vals[n - 1 - lo]


def bootstrap_diff_ci(b: list[float], a: list[float], stat: str = "median", iters: int = 1000,
                      seed: int = 0, z_level: float = 0.95) -> tuple[float, float]:
    """Percentile bootstrap CI for `stat(b) - stat(a)` with two independent resamples per iteration.

    Track F compares two timing classes, which are independent samples, so every iteration draws one
    resample from each (`b` first, then `a`). Quantiles come from `_quantile_pair`, the lab's only
    quantile rule.
    """
    import random
    import statistics as _st

    if not a or not b:
        raise ValueError("bootstrap_diff_ci needs at least one observation per sample")
    fn = {"mean": _st.mean, "median": _st.median}[stat]
    rng = random.Random(seed)
    vals = sorted(fn(rng.choices(b, k=len(b))) - fn(rng.choices(a, k=len(a))) for _ in range(iters))
    return _quantile_pair(vals, z_level)
