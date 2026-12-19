"""Task 5 — bootstrap CI of a class difference + Mann–Whitney U."""

import pytest

from lab.common.stats import _quantile_pair, bootstrap_diff_ci, mann_whitney_u

#: two samples whose means differ by exactly 1 (11 vs 10)
_B = [11, 12, 10, 11, 13, 9, 11]
_A = [10, 11, 9, 10, 12, 8, 10]


def test_bootstrap_diff_ci_brackets_the_difference_and_is_seed_stable():
    lo, hi = bootstrap_diff_ci(_B, _A, stat="mean", iters=500, seed=1)
    assert lo < 1 < hi
    assert (lo, hi) == bootstrap_diff_ci(_B, _A, stat="mean", iters=500, seed=1)


def test_bootstrap_diff_ci_refuses_an_empty_sample():
    for b, a in (([], _A), (_B, []), ([], [])):
        with pytest.raises(ValueError):
            bootstrap_diff_ci(b, a)


def test_quantile_pair_clamps_and_refuses_degenerate_levels():
    vals = [1.0, 2.0, 3.0, 4.0]
    assert _quantile_pair(vals, 0.95) == (1.0, 4.0)
    assert _quantile_pair([7.0], 0.95) == (7.0, 7.0)  # a single observation must not raise IndexError
    # (1 - tail) * n reaches n as z_level → 1: the upper index must still stay inside the sample
    assert _quantile_pair(vals, 0.999999999) == (1.0, 4.0)
    with pytest.raises(ValueError):
        _quantile_pair([], 0.95)
    for bad in (0.0, 1.0, -0.5, 1.5):
        with pytest.raises(ValueError):
            _quantile_pair(vals, bad)


def test_quantile_pair_trims_the_same_number_from_both_tails():
    vals = [float(v) for v in range(1000)]
    assert _quantile_pair(vals, 0.95) == (25.0, 974.0)  # 25 resamples cut from each tail


def test_mann_whitney_refuses_an_empty_sample():
    for a, b in (([], [1, 2]), ([1, 2], []), ([], [])):
        with pytest.raises(ValueError):
            mann_whitney_u(a, b)


def test_mann_whitney_separates_disjoint_samples():
    _, p = mann_whitney_u([1, 2, 3, 4, 5], [100, 101, 102, 103, 104])
    assert p < 0.05


def test_mann_whitney_overlapping_not_significant():
    _, p = mann_whitney_u([1, 2, 3, 4, 5], [2, 3, 4, 5, 6])
    assert p > 0.05


def test_mann_whitney_tie_correction_handles_heavy_ties():
    # heavy ties (discrete values) must not crash and must give a sane p
    _, p = mann_whitney_u([100, 100, 100, 142, 142], [100, 142, 142, 184, 184])
    assert 0.0 <= p <= 1.0
    # identical samples → no separation → p near 1
    _, p2 = mann_whitney_u([100, 142, 184], [100, 142, 184])
    assert p2 > 0.5
