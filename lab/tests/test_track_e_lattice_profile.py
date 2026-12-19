"""Track E — hồ sơ lattice (số chiều / thời gian / δ) theo mô hình rò rỉ."""

import math

from fpylll import LLL

from lab.common.curves import load_d1
from lab.track_e.experiments.lattice_profile import (
    basis_stats,
    det_log2,
    log2_int,
    profile_all,
    profile_case,
)
from lab.track_e.hnp import biased_signatures
from lab.track_e.lattice import build_matrix, hnp_from_msb, recover_hnp


def _bareiss_det(rows: list[list[int]]) -> int:
    """Định thức chính xác (phép khử không phân số Bareiss) — dùng để kiểm công thức giải tích."""
    M = [list(r) for r in rows]
    n = len(M)
    prev = 1
    sign = 1
    for k in range(n - 1):
        if M[k][k] == 0:
            swap = next((i for i in range(k + 1, n) if M[i][k] != 0), None)
            if swap is None:
                return 0
            M[k], M[swap] = M[swap], M[k]
            sign = -sign
        pivot = M[k][k]
        for i in range(k + 1, n):
            for j in range(k + 1, n):
                M[i][j] = (M[i][j] * pivot - M[i][k] * M[k][j]) // prev
        prev = pivot
    return sign * M[n - 1][n - 1]


def test_keep_matrix_is_opt_in():
    """`meta` mặc định vẫn là dict JSON-serialisable (solver cũ ghi thẳng ra file)."""
    c = load_d1()["secp256k1"]
    _d, Q, sigs = biased_signatures(c, 6, 128, 1)
    t, a, B = hnp_from_msb(c, sigs, 128)
    _found, meta = recover_hnp(c, Q, t, a, B)
    assert "matrix" not in meta
    _found, meta = recover_hnp(c, Q, t, a, B, keep_matrix=True)
    assert hasattr(meta["matrix"], "nrows")


def test_det_formula_matches_exact_determinant():
    """`det(L) = n^(2m+1) · beff²` phải khớp định thức tính đúng trên đường cong toy (cả hai biến thể recenter)."""
    c = load_d1()["toy16"]
    _d, _Q, sigs = biased_signatures(c, 4, 4, 1)
    t, a, B = hnp_from_msb(c, sigs, 4)
    for recenter in (True, False):
        M, beff = build_matrix(c.n, t, a, B, recenter)
        rows = [[int(M[i, j]) for j in range(M.ncols)] for i in range(M.nrows)]
        exact = _bareiss_det(rows)
        assert exact == c.n ** (2 * len(t) + 1) * beff ** 2
        assert math.isclose(det_log2(c.n, len(t), beff), log2_int(exact), rel_tol=1e-12)


def test_basis_stats_matches_the_definition():
    """δ đo từ ‖b‖ ngắn nhất và det giải tích; không phải hằng số nào đó của fpylll."""

    class FakeMatrix:
        nrows = 3
        ncols = 3

        def __getitem__(self, ij):
            i, j = ij
            return [[4, 0, 0], [0, 4, 0], [0, 0, 8]][i][j]

    stats = basis_stats(FakeMatrix(), n=2, beff=4)
    # m = dim − 2 = 1 ⇒ det = 2^(2·1+1)·4² = 128 ; ‖b‖ ngắn nhất = 4
    assert math.isclose(stats["log2_det"], math.log2(128), rel_tol=1e-9)
    assert math.isclose(stats["shortest_row_log2_norm"], 2.0, rel_tol=1e-9)
    expected = 2 ** ((2.0 - math.log2(128) / 3) / 3)
    assert math.isclose(stats["root_hermite_factor"], expected, rel_tol=1e-6)
    # Lattice nhúng Kannan có vector trồng ngắn hơn nhiều so với det^(1/dim) ⇒ δ đo được < 1 là hợp lệ.
    assert 0.0 < stats["root_hermite_factor"] < 1.0


def test_profile_row_shape_and_honest_fields():
    rows = profile_all(cases=[("secp256k1", "msb_zero", 6, {"zero_msb_bits": 128}, 1)])
    assert len(rows) == 1
    r = rows[0]
    assert set(r) == {"curve", "curve_bits", "model", "leak_params", "n_signatures", "leaked_bits", "seed",
                      "lattice_dim", "bound_bits", "recentered", "reduction", "lll_delta", "seconds",
                      "shortest_row_log2_norm", "log2_det", "root_hermite_factor",
                      "key_row_log2_norm", "key_row_root_hermite", "candidate", "recovered"}
    assert r["leak_params"] == {"zero_msb_bits": 128}
    assert r["lattice_dim"] == r["n_signatures"] + 2
    assert r["recovered"] is True and r["candidate"] is True
    assert r["root_hermite_factor"] > 0.0 and r["seconds"] >= 0.0
    assert r["key_row_log2_norm"] is not None and r["key_row_root_hermite"] > 0.0
    assert r["recentered"] is True and r["reduction"] == "LLL"
    # δ thuật toán là tham số thật của fpylll, không phải số gõ tay trong báo cáo.
    assert r["lll_delta"] == float(LLL.DEFAULT_DELTA)
    assert 0.25 < r["lll_delta"] <= 1.0


def test_shortest_row_is_structural_not_the_key_row():
    """Ở một ca thu hồi được, vector cơ sở ngắn nhất là vector cấu trúc `±n·beff·e_m` (hệ số d = n, e = 0),
    KHÔNG phải vector khoá — đó là lý do báo cáo ghi thêm `key_row_*` bên cạnh `root_hermite_factor`."""
    c = load_d1()["secp256k1"]
    d, Q, sigs = biased_signatures(c, 48, 8, 1)
    t, a, B = hnp_from_msb(c, sigs, 8)
    found, meta = recover_hnp(c, Q, t, a, B, keep_matrix=True)
    M = meta["matrix"]                      # cơ sở ĐÃ rút gọn (build_matrix trả về cơ sở gốc)
    _M0, beff = build_matrix(c.n, t, a, B, True)
    assert found == d
    m = len(t)
    shortest = min(range(M.nrows), key=lambda i: sum(int(M[i, j]) ** 2 for j in range(M.ncols)))
    coords = [int(M[shortest, j]) for j in range(M.ncols)]
    assert all(x == 0 for x in coords[:m]) and coords[m + 1] == 0
    assert abs(coords[m]) == c.n * beff
    stats = basis_stats(M, c.n, beff, key=found)
    assert stats["key_row_log2_norm"] > stats["shortest_row_log2_norm"]


def test_profile_reports_failure_without_pretending():
    """Ca quá ít chữ ký cho độ thiên lệch nhỏ: không có candidate, `recovered` False, nhưng δ và thời gian
    vẫn được ghi (đó là thông tin, không phải lỗi); các trường khoá phải là `null`, không phải 0."""
    r = profile_case("secp256k1", "msb_zero", 4, {"zero_msb_bits": 2}, 1)
    assert r["recovered"] is False
    assert r["candidate"] is False
    assert r["root_hermite_factor"] > 0.0
    assert r["key_row_log2_norm"] is None and r["key_row_root_hermite"] is None
    assert r["lattice_dim"] == 6
