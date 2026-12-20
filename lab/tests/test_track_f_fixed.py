"""Task 7 — Track F F07: fixed-build re-test, two independent levels."""

import lab.track_f.experiments.collect_run as collect_run
import lab.track_f.experiments.fixed.run_fixed as run_fixed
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


def test_a_detected_retest_carries_no_sensitivity_limit(monkeypatch):
    """The sensitivity limit bounds a NULL result; a detected run must not be stamped with the timer
    resolution, which is not a sensitivity limit at all."""
    leaky = [{"trace_id": i, "bit": i % 2, "ns": 3960.0 if i % 2 else 1960.0, "error": False}
             for i in range(40)]
    monkeypatch.setattr(run_fixed, "collect_aligned", lambda *a, **k: (leaky, 0))
    out = retest(trials=1, scale=1, n_per_class=20)
    assert out["leakage_detection"] == "detected"
    assert out["sensitivity_limit_ns"] is None


def test_retest_collects_with_the_same_policy_as_f04(monkeypatch):
    """Same class order (balanced, shuffled from the public seed — never a fixed "01"*n pattern) and the
    same alignment guard + `ns<=0` exclusion, so the null block is comparable with the vuln/ct blocks."""
    seen = {}

    def fake_collect_aligned(target, *, scale, trials, bits):
        seen.update(target=target, bits=bits, scale=scale, trials=trials)
        return [{"trace_id": i, "bit": int(b), "ns": 1000.0, "error": False} for i, b in enumerate(bits)], 0

    monkeypatch.setattr(run_fixed, "collect_aligned", fake_collect_aligned)
    out = retest(trials=7, scale=3, n_per_class=5, seed=9)
    assert seen["target"] == "ct" and seen["scale"] == 3 and seen["trials"] == 7
    assert seen["bits"] == collect_run._balanced_bits(5, 9)
    assert seen["bits"] != "01" * 5
    assert out["leakage_detection"] == "not_detected"
