"""Task 6 — Track E sweep E05 (success rate + Wilson CI, failures kept)."""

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
