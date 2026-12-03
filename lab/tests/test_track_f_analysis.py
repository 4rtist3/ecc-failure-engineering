"""Task 5 — Track F F05 leakage analysis on real probe traces."""

from lab.track_f.analysis import analyze
from lab.track_f.collector import collect


def test_analysis_detects_positive_leak():
    rows = collect("vuln", scale=3000, trials=80, bits="01" * 60)
    a = analyze(rows)
    assert a["detected"] is True
    assert a["ci_median_diff"][0] > 0 or a["ci_median_diff"][1] < 0


def test_analysis_rejects_negative_and_keeps_sensitivity_limit():
    rows = collect("ct", scale=3000, trials=80, bits="01" * 60)
    a = analyze(rows)
    assert a["detected"] is False
    assert "sensitivity_limit_ns" in a
    assert a["ci_also_reported_not_only_p"] is True
