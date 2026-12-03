"""Task 7 — Track F F07: fixed-build re-test, two independent levels."""

from lab.track_f.experiments.fixed.run_fixed import retest


def test_fixed_build_not_detected_with_sensitivity_limit():
    out = retest(trials=100, scale=3000)
    assert out["leakage_detection"] == "not_detected"
    assert out["key_recovery"] == "not_attempted"
    assert out["sensitivity_limit_ns"] > 0


def test_reports_two_levels_separately():
    out = retest(trials=80, scale=2000)
    assert "leakage_detection" in out and "key_recovery" in out
    assert "p>0.05 does not prove" in out["note"]
    assert "synthetic" in out["label"]
