"""Track F — native probe: timer backend + độ phân giải thật trên host này (mục 1.a.7, mục 3)."""

import platform

import pytest

from lab.track_f.collector import collect, compile_probe
from lab.track_f.environment import MAX_CVE_TIMER_RESOLUTION_NS, calibrated_timer
from lab.track_f.experiments.evidence_run import probe_report, quantization


def test_probe_self_calibration_is_measured_in_c():
    cal = calibrated_timer(compile_probe())
    assert cal is not None, "gcc must be able to build lab/track_f/probe/probe.c"
    assert cal["resolution_ns"] > 0
    assert "measured in C" in cal["resolution_method"]  # never the Python upper bound
    assert cal["timer"]


def test_quantization_of_a_synthetic_trace_list():
    q = quantization([{"ns": 2000}, {"ns": 3960}, {"ns": 1960}], 40)
    assert q["gcd_ns"] == 40 and q["all_multiples_of_tick"] is True
    assert q["n_multiples_of_tick"] == 3 and q["fraction_multiples_of_tick"] == 1.0
    assert q["min_ns"] == 1960 and q["max_ns"] == 3960 and q["n_traces_checked"] == 3
    odd = quantization([{"ns": 2000}, {"ns": 3961}], 40)
    assert odd["all_multiples_of_tick"] is False
    assert odd["n_multiples_of_tick"] == 1 and odd["fraction_multiples_of_tick"] == 0.5


def test_quantization_of_a_zero_tick_reports_a_reason_instead_of_dividing_by_zero():
    """A clock finer than 0.5 ns (or an uncalibrated timer) rounds to a 0 ns tick: say why nothing was
    computed instead of raising ZeroDivisionError or silently returning None."""
    for tick in (0, -40):
        q = quantization([{"ns": 2000}, {"ns": 3960}], tick)
        assert q["tick_ns"] == tick and q["n_traces_checked"] == 2
        assert q["n_multiples_of_tick"] is None and q["fraction_multiples_of_tick"] is None
        assert q["all_multiples_of_tick"] is None and q["reason"]
        assert q["min_ns"] == 2000 and q["max_ns"] == 3960


def test_probe_report_separates_a_failed_calibration_from_a_sub_half_ns_clock(tmp_path, monkeypatch):
    """`quantization: null` used to mean both "the probe could not calibrate" and "the clock is finer than
    0.5 ns"; the two now say which one they are."""
    import lab.track_f.experiments.evidence_run as ev

    exe = tmp_path / "probe"
    exe.write_bytes(b"x")
    monkeypatch.setattr(ev, "compile_probe", lambda *a, **k: exe)
    monkeypatch.setattr(ev, "set_calibrated_timer", lambda t: None)  # never touch the session's clock
    monkeypatch.setattr(ev, "describe_timing_host",
                        lambda: {"compiler": "gcc", "host": {}, "host_suitable_for_cve_timing": False,
                                 "reason": "test host"})
    traces = [{"ns": 2000}]

    monkeypatch.setattr(ev, "calibrated_timer", lambda b: None)
    rep = ev.probe_report(traces)
    assert rep["quantization"] is None and rep["quantization_reason"]

    monkeypatch.setattr(ev, "calibrated_timer",
                        lambda b: {"timer": "clock_gettime(CLOCK_MONOTONIC)", "resolution_ns": 0.4,
                                   "resolution_method": "measured in C: median of smallest observed increments"})
    rep = ev.probe_report(traces)
    assert rep["quantization"]["tick_ns"] == 0 and rep["quantization"]["reason"]
    assert "quantization_reason" not in rep


@pytest.mark.skipif(platform.system() != "Linux", reason="counter quantisation is a Linux/ARM fact here")
def test_live_traces_are_quantised_by_the_calibrated_tick():
    rows = collect("vuln", scale=1000, trials=5, bits="01" * 10)
    cal = calibrated_timer(compile_probe())
    tick = int(round(cal["resolution_ns"]))
    q = quantization(rows, tick)
    assert q["tick_ns"] == tick and q["n_traces_checked"] == len(rows)
    # a coarse counter: most readings land on a tick, but the fixed-point ns conversion means the
    # report must state the measured fraction rather than assume every value is a multiple
    assert q["n_multiples_of_tick"] == sum(1 for r in rows if int(r["ns"]) % tick == 0)
    assert q["fraction_multiples_of_tick"] >= 0.8


def test_probe_report_never_upgrades_host_suitability():
    rows = collect("vuln", scale=1000, trials=5, bits="01" * 5)
    rep = probe_report(rows)
    assert rep["timer_backend_is_rdtsc"] is False
    assert rep["timer"]["resolution_ns"] > 0
    # the report must carry the probe's own clock, not the Python estimate
    assert "measured in C" in rep["timer"]["resolution_method"]
    expected = (platform.system() == "Linux" and platform.machine() == "x86_64"
                and rep["timer"]["resolution_ns"] <= MAX_CVE_TIMER_RESOLUTION_NS)
    assert rep["host_suitable_for_cve_timing"] is expected
    if platform.machine() in ("aarch64", "arm64"):
        assert rep["host_suitable_for_cve_timing"] is False
        assert "x86_64" in rep["reason"]
