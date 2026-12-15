"""Task 6 — Track E sweep E05 (success rate + Wilson CI, failures kept)."""

import pytest

from lab.track_e.experiments.run_e import GRID, sweep


def test_grid_is_fixed_before_run():
    # Grid chốt trước: có ít nhất một cấu hình dễ và một cấu hình thiếu chữ ký.
    counts = {g["count"] for g in GRID}
    assert min(counts) <= 4 and max(counts) >= 6


def test_sweep_reports_rate_and_ci_including_failures(tmp_path):
    rows = sweep(seeds=[1, 2, 3, 4, 5], runs_root=tmp_path)
    assert any(r["success_rate"] == 1.0 for r in rows)   # cấu hình dễ
    assert any(r["success_rate"] < 1.0 for r in rows)    # cấu hình khó giữ lại
    for r in rows:
        assert r["trials"] == 5
        assert r["ci_low"] <= r["success_rate"] <= r["ci_high"]
        assert r["failures_kept"] is True


def test_grid_leak_bits_are_meaningful():
    from lab.common.curves import load_d1

    curves = load_d1()
    for g in GRID:
        if "known_bits" in g:
            bitlen = curves[g["curve"]].n.bit_length()
            assert g["known_bits"] < bitlen - 16, g  # not "almost the whole nonce is known"


ROW_KEYS = {"N", "trials", "recovered", "rate", "ci_low", "ci_high"}


@pytest.mark.slow
def test_e_sweep_covers_N_around_60_p521(tmp_path):
    from lab.track_e.experiments.run_e import sweep_n_p521

    rows = sweep_n_p521(seeds=[1, 2, 3], runs_root=tmp_path)
    ns = [r["N"] for r in rows]
    assert min(ns) < 60 < max(ns) and 60 in ns
    for r in rows:
        assert ROW_KEYS <= set(r)
        assert r["trials"] == 3 and 0 <= r["recovered"] <= 3
        assert r["ci_low"] <= r["rate"] <= r["ci_high"]
    # non-vacuous: the sweep must actually SHOW the transition (below the LLL threshold fails, above succeeds)
    by_n = {r["N"]: r for r in rows}
    assert by_n[min(ns)]["rate"] == 0.0, rows
    assert by_n[max(ns)]["rate"] > 0.0 and by_n[max(ns)]["rate"] > by_n[min(ns)]["rate"], rows
    assert list(tmp_path.glob("track-e/*/sweep_n.json"))


def test_ctf_corpus_leak_is_meaningful():
    import inspect
    import re

    from lab.track_e import ctf_corpus

    for bits in re.findall(r"known_bits=(\d+)", inspect.getsource(ctf_corpus.build)):
        assert int(bits) <= 12
