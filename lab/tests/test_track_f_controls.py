"""Task 3 — Track F F03: controls + sensitivity/resolution check."""

from lab.track_f.controls import run_controls


def test_positive_control_shows_separation_above_resolution():
    r = run_controls(trials=100, scale=3000)
    assert r["positive"]["separation_ns"] > 10 * r["resolution_ns"]
    assert r["sensitive"] is True


def test_negative_control_has_no_meaningful_separation():
    r = run_controls(trials=100, scale=3000)
    assert r["negative"]["separation_ns"] < r["positive"]["separation_ns"] / 5


def test_control_labeled_synthetic():
    assert "synthetic" in run_controls(trials=50, scale=2000)["label"]
