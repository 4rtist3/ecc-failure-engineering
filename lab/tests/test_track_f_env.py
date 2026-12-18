"""Task 1 — Track F F01: timing host standardization + timer calibration (platform-aware)."""

import platform
import stat
import sys

import pytest

import lab.track_f.environment as env
from lab.track_f.collector import probe_target
from lab.track_f.environment import calibrated_timer, describe_timing_host, timer_info


def test_timer_info_converts_ticks_to_ns(monkeypatch):
    monkeypatch.setattr(env, "_CALIBRATED", None)  # another test may have run the native probe
    t = timer_info()
    if sys.platform == "darwin":
        assert t["timer"] == "mach_absolute_time"
        assert abs(t["resolution_ns"] - t["timebase_numer"] / t["timebase_denom"]) < 1e-9
    else:
        assert t["timer"] == "clock_gettime(CLOCK_MONOTONIC)"
        assert "estimate" in t["resolution_method"], "a Python reading must not pretend to be calibrated"
    assert t["resolution_ns"] > 1  # ns đã quy đổi, không để tick thô


def test_host_suitable_requires_linux_x86_64_and_fine_timer():
    d = describe_timing_host()
    t = timer_info()
    expected = (platform.system() == "Linux" and platform.machine() == "x86_64"
                and t["resolution_ns"] <= env.MAX_CVE_TIMER_RESOLUTION_NS)
    assert d["host_suitable_for_cve_timing"] is expected
    assert d["reason"]
    assert d["timer"]["timer"] == t["timer"]
    assert d["compiler"]


def test_probe_target_maps_profile_build_and_rejects_unknown():
    assert (probe_target("vuln"), probe_target("fixed")) == ("vuln", "ct")
    assert probe_target("ct") == "ct"
    with pytest.raises(ValueError):
        probe_target("constant-time")


def _fake_probe(tmp_path, stdout):
    exe = tmp_path / "probe"
    exe.write_text(f"#!/bin/sh\necho '{stdout}'\n")
    exe.chmod(exe.stat().st_mode | stat.S_IXUSR)
    return exe


def test_calibration_comes_from_the_compiled_probe_when_available(tmp_path):
    exe = _fake_probe(tmp_path, '{"timer":"fake clock","resolution_ns":12.5,"resolution_method":"measured in C"}')
    cal = calibrated_timer(exe)
    assert (cal["timer"], cal["resolution_ns"]) == ("fake clock", 12.5)
    assert cal["calibrated_by"] == str(exe)


@pytest.mark.parametrize("stdout", ["not json", '{"timer":"x","resolution_ns":0}', "", '{"trace_id":0,"bit":0,"ns":5}'])
def test_unusable_calibration_is_ignored(tmp_path, stdout):
    assert calibrated_timer(_fake_probe(tmp_path, stdout)) is None


def test_timer_info_prefers_calibration_otherwise_labels_the_estimate(monkeypatch):
    monkeypatch.setattr(env, "_CALIBRATED", None)
    est = timer_info()
    assert est["resolution_ns"] > 0 and est["timer"]
    if sys.platform != "darwin":
        assert "estimate" in est["resolution_method"], "a Python reading must not pretend to be calibrated"
    env.set_calibrated_timer({"timer": "probe clock", "resolution_ns": 12.5, "resolution_method": "measured in C"})
    try:
        assert timer_info()["resolution_ns"] == 12.5
    finally:
        monkeypatch.setattr(env, "_CALIBRATED", None)
