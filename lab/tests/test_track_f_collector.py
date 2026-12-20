"""Task 2 — Track F F02: native probe + collector."""

from lab.track_f.collector import collect, compile_probe


def test_collector_compiles_and_runs_probe():
    rows = collect("vuln", scale=2000, trials=50, bits="0101")
    assert len(rows) == 4
    assert all("ns" in r and "bit" in r and r["ns"] > 0 for r in rows)


def test_one_trace_per_operation_and_timer_unit():
    rows = collect("vuln", scale=1000, trials=30, bits="01")
    assert {r["bit"] for r in rows} == {0, 1}
    assert all(r["timer_unit"] == "ns" and r["ns"] > 40 for r in rows)  # ns, ≥ ~1 tick


def test_compile_produces_executable():
    exe = compile_probe()
    assert exe.exists()


# ---- Task 14: OpenSSL vuln/patched adapter, detection-level, honestly labelled ----
import json
import platform

import pytest

from lab.track_f import openssl_adapter
from lab.track_f.collector import collect_openssl_record

ARM_HOST = {"host": {"machine": "aarch64"}, "host_suitable_for_cve_timing": False,
            "timer": {"timer": "arm_cntvct_el0", "resolution_ns": 40.0}}


def _sample_stats():
    def s(ver, med):
        return {"openssl": ver, "counter": "arm_cntvct_el0", "counter_hz": 25_000_000, "n": 100,
                "median_ticks": med, "p10_ticks": med - 5, "p90_ticks": med + 5,
                "median_ns": med * 40.0, "tick_resolution_ns": 40.0}
    return {"vuln": s("OpenSSL 3.0.15", 1000), "patched": s("OpenSSL 3.0.16", 1100)}


def test_openssl_adapter_measures_both_builds(tmp_path):
    if not openssl_adapter.builds_available():
        pytest.skip("needs ecclab/openssl image (deploy/docker/openssl.Dockerfile); shape covered below")
    stats = openssl_adapter.measure_both(iters=300, workdir=tmp_path)
    assert set(stats) == {"vuln", "patched"}
    for st in stats.values():
        assert st["n"] == 300 and st["median_ticks"] > 0 and st["median_ns"] > 0
    assert "3.0.15" in stats["vuln"]["openssl"] and "3.0.16" in stats["patched"]["openssl"]


def test_adapter_shape_and_missing_build_fails_loudly(tmp_path):
    assert openssl_adapter.summarize([10, 20, 30, 40, 50], 25_000_000)["median_ns"] == 30 * 40.0
    d = openssl_adapter.detect_difference(_sample_stats())
    assert d["detectable"] and d["median_diff_ns"] < 0
    with pytest.raises(FileNotFoundError):  # never fakes a missing build
        openssl_adapter.measure_both(root=tmp_path)


def test_label_marks_arm_counter_not_rdtsc():
    rec = collect_openssl_record(stats=_sample_stats(), host=ARM_HOST)
    assert rec["host_suitable_for_cve_timing"] is False
    assert rec["level"] == "detection" and rec["not_rdtsc"] is True
    assert "cntvct" in rec["counter_source"] or "clock_gettime" in rec["counter_source"]
    assert rec["key_extraction_attempted"] is False
    assert set(rec["builds"]) == {"vuln", "patched"} and rec["cve"] == "CVE-2024-13176"
    # honesty: the record never claims rdtsc as its source or a key recovery
    flat = json.dumps({k: v for k, v in rec.items() if k != "limitations"}).lower()
    assert "rdtsc" not in flat.replace("not_rdtsc", "")
    assert "key recovered" not in flat and rec["key_recovered"] is False


def test_live_host_label_when_arm():
    if platform.machine() not in ("aarch64", "arm64"):
        pytest.skip("not an ARM host")
    rec = collect_openssl_record(stats=_sample_stats())
    assert rec["host_suitable_for_cve_timing"] is False


def test_openssl_record_writer_keeps_the_labels(tmp_path, monkeypatch):
    """An injected `stats` block is not a measurement, so the record must not be stamped
    `real-measurement-detection-level` (the committed D6 record was measured live and keeps that label)."""
    from lab.track_f.openssl_record import write_record

    out = tmp_path / "rec.json"
    doc = write_record(300, out, stats=_sample_stats(), host=ARM_HOST)
    saved = json.loads(out.read_text())
    assert saved == json.loads(json.dumps(doc))
    assert saved["label"] == "injected-stats-not-a-measurement" and saved["stats_injected"] is True
    assert saved["iters"] == 300 and saved["record"]["cve"] == "CVE-2024-13176"
    assert saved["record"]["not_rdtsc"] is True and saved["record"]["key_recovered"] is False
    assert saved["record"]["difference"]["detectable"] is True  # what the stats say, nothing else
    monkeypatch.setattr(openssl_adapter, "builds_available", lambda root=None: False)
    with pytest.raises(SystemExit):  # no builds, no injected stats: loud, never faked
        write_record(10, tmp_path / "x.json")


def test_live_record_keeps_the_real_measurement_label(tmp_path, monkeypatch):
    """Measured live (no injected stats) => the committed shape: real-measurement label, no injected flag."""
    import lab.track_f.openssl_record as rec_mod

    measured = collect_openssl_record(stats=_sample_stats(), host=ARM_HOST)
    monkeypatch.setattr(rec_mod, "collect_openssl_record", lambda **kw: measured)
    monkeypatch.setattr(openssl_adapter, "builds_available", lambda root=None: True)
    doc = rec_mod.write_record(300, tmp_path / "live.json", host=ARM_HOST)
    assert doc["label"] == "real-measurement-detection-level" and "stats_injected" not in doc


def test_summarize_rejects_a_failed_measurement_instead_of_reporting_zero():
    """A zero/negative tick means the bench timed nothing: a FAILED measurement, never a zero median."""
    for bad in ([], [0, 0, 0], [10, 0, 30], [-5, 10]):
        with pytest.raises(ValueError):
            openssl_adapter.summarize(bad, 25_000_000)
    with pytest.raises(ValueError):
        openssl_adapter.summarize([10, 20], 0)


def test_detect_difference_never_calls_a_zero_median_a_detection():
    """Cached/injected stats can still carry a zero median: `detectable` must stay false for them."""
    st = _sample_stats()
    st["patched"] = {**st["patched"], "median_ticks": 0, "p10_ticks": 0, "p90_ticks": 0, "median_ns": 0.0}
    d = openssl_adapter.detect_difference(st)
    assert d["relative_diff"] is None and d["detectable"] is False
    assert d["exceeds_tick"] is True  # the gap is real, the measurement is not
