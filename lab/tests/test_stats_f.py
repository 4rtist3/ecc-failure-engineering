"""Task 5 — bootstrap CI + Mann–Whitney U."""

from lab.common.stats import bootstrap_ci, mann_whitney_u


def test_bootstrap_ci_brackets_mean():
    lo, hi = bootstrap_ci([10, 11, 9, 10, 12, 8, 10], stat="mean", iters=500, seed=1)
    assert lo < 10 < hi


def test_mann_whitney_separates_disjoint_samples():
    _, p = mann_whitney_u([1, 2, 3, 4, 5], [100, 101, 102, 103, 104])
    assert p < 0.05


def test_mann_whitney_overlapping_not_significant():
    _, p = mann_whitney_u([1, 2, 3, 4, 5], [2, 3, 4, 5, 6])
    assert p > 0.05
