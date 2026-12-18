"""Task 1 — Wilson binomial confidence interval (pure Python)."""

import pytest

from lab.common.stats import wilson_interval


def test_wilson_interval_known_values():
    lo, hi = wilson_interval(8, 10)
    assert lo == pytest.approx(0.4901568467, abs=1e-9)
    assert hi == pytest.approx(0.9433190520, abs=1e-9)


def test_wilson_zero_success_lower_is_zero():
    lo, hi = wilson_interval(0, 10)
    assert lo == 0.0 and hi == pytest.approx(0.2775401688, abs=1e-9)


def test_wilson_full_success_upper_near_one():
    lo, hi = wilson_interval(10, 10)
    assert hi == 1.0 and lo == pytest.approx(0.7224598312, abs=1e-9)


def test_wilson_zero_trials_is_full_interval():
    assert wilson_interval(0, 0) == (0.0, 1.0)
