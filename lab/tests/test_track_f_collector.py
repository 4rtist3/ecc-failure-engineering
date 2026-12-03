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
