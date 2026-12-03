"""Task 1 — Track F F01: timing host standardization + timer calibration."""

from lab.track_f.environment import describe_timing_host, timer_info


def test_timer_info_converts_ticks_to_ns():
    t = timer_info()
    assert t["timer"] == "mach_absolute_time"
    assert abs(t["resolution_ns"] - t["timebase_numer"] / t["timebase_denom"]) < 1e-9
    assert t["resolution_ns"] > 1  # ns đã quy đổi, không để tick thô


def test_host_marked_unsuitable_on_arm_mac():
    d = describe_timing_host()
    assert d["host_suitable_for_cve_timing"] is False
    assert "x86_64" not in d["host"]["machine"].lower()
    assert d["reason"]
    assert d["timer"]["timer"] == "mach_absolute_time"
