"""Track E — hồ sơ lattice theo mô hình rò rỉ: số chiều, thời gian giải, hệ số Hermite.

Mục "Track E: ghi thời gian lattice / số chiều / δ theo từng model" của `docs/report/independent-review.md`.
Mỗi dòng là MỘT lần giải thật trên dữ liệu synthetic do chính bộ ký của lab sinh ra:

* bộ ký sinh `(d, Q, sigs)` và phần rò rỉ (bit cao/thấp đã biết); người giải chỉ nhận `(t, a, B)` suy ra từ
  chữ ký công khai + `Q`, **không** nhận `d`, nonce hay seed;
* `recover_hnp` chỉ trả candidate đã tự xác minh trên đường cong (`d·G == Q`), nên `recovered` là kết quả
  kiểm chứng, không phải lời khai của solver.

Hai đại lượng `δ` khác nhau được ghi tách bạch, vì chúng không cùng nghĩa:

* `lll_delta` — **tham số thuật toán**: hệ số Lovász mà `LLL.reduction(M)` của fpylll dùng (đọc từ
  `LLL.DEFAULT_DELTA`, không hard-code). Đây là `δ` theo nghĩa "tham số cấu hình của phép rút gọn".
* `root_hermite_factor` — **đại lượng đo được** của cơ sở sau rút gọn, theo định nghĩa
  `‖b‖ = δ^dim · det(L)^(1/dim)` với `b` là vector cơ sở ngắn nhất. Với lattice HNP có nhúng Kannan,
  vector "trồng" (ứng viên khoá) ngắn hơn rất nhiều so với `det(L)^(1/dim)`, nên giá trị đo được **có thể
  nhỏ hơn 1**; đó là đặc tính của bài toán, không phải lỗi đo. Vì vậy trường này KHÔNG được diễn giải
  thành "chất lượng LLL" và không so sánh được với con số ~1,02 của lattice ngẫu nhiên.
* `key_row_log2_norm` / `key_row_root_hermite` — cùng công thức nhưng áp cho **vector khoá** (hàng có
  toạ độ cuối `±n·beff` và toạ độ `m` bằng `±beff·d` với `d` đã xác minh `d·G = Q`); `null` khi không thu hồi
  được khoá. Nếu cơ sở rút gọn có nhiều hàng khớp thì lấy hàng **ngắn nhất**. Ở các ca thu hồi được,
  vector cơ sở ngắn nhất **không phải** vector khoá mà là vector cấu trúc `±n·beff·e_m` (sinh từ hệ số
  `d = n`, `e = 0`; có test khoá lại), nên `root_hermite_factor` mô tả cấu trúc lattice, còn `key_row_*`
  mới cho biết vector khoá nằm thấp hơn `det^(1/dim)` bao nhiêu bit.

`recentered` — `profile_case` gọi `recover_hnp` với `recenter=True` (mặc định) cho **mọi** dòng, kể cả
`msb_zero`. Đường `msb_zero` chuẩn của Track E (`hnp.recover_msb`, dùng bởi `run_e._trial` và
`run_e.run_profile`) thì ghim `recenter=False` để giữ lattice y hệt bản M6. Vì vậy `bound_bits`,
`seconds`, `recovered` và các đại lượng δ của **dòng `msb_zero` ở đây KHÔNG so sánh được** với số đo
`msb_zero` của `run_e`: cùng curve / số chữ ký / số bit / seed vẫn là hai lattice khác nhau (`beff = B//2`
so với `B`). Các dòng `msb_known` / `lsb_known` / `window` dùng cùng `recenter=True` như `run_e`; riêng
dòng `P-521 msb_zero` khớp với `run_e._trial_p521` (cũng `recenter=True`).

Dòng nào không dựng được instance hoặc lattice (`hnp_from_window` ném `ValueError` vì cửa sổ rò rỉ không
chừa bit ẩn nào, hoặc `recover_hnp` trả `{"error": ...}` vì bound rỗng) được trả về với khoá `error` thay
cho các cột đo, thay vì ném `KeyError`/`ValueError` — `profile_all`/`main` vì thế luôn ghi được bảng.

`det(L)` tính giải tích (`n^(2m+1) · beff²`, xem `lattice.build_matrix`) trong miền log2 nên không tràn số;
test kiểm công thức này với định thức tính đúng bằng phép khử Bareiss trên đường cong toy.

Chạy: `python -m lab.track_e.experiments.lattice_profile` → `runs/track-e/<stamp>/lattice_profile.json`.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import math
import time
from pathlib import Path

from fpylll import LLL

from lab.common.curves import load_d1
from lab.common.paths import new_run_dir
from lab.track_e.hnp import biased_signatures
from lab.track_e.lattice import build_matrix, hnp_from_msb, recover_hnp
from lab.track_e.leak_models import (
    hnp_from_window,
    sign_lsb_known,
    sign_msb_known,
    sign_window,
)

REPO_ROOT = Path(__file__).resolve().parents[3]

# (curve, model, số chữ ký, tham số rò rỉ, seed). Dòng cuối là ca **thất bại có chủ đích** (quá ít chữ ký cho
# độ thiên lệch 4 bit) để bảng không chỉ gồm các ca đẹp.
CASES: list[tuple] = [
    ("secp256k1", "msb_zero", 48, {"zero_msb_bits": 8}, 1),
    ("secp256k1", "msb_known", 48, {"known_bits": 8}, 1),
    ("secp256k1", "lsb_known", 48, {"known_bits": 8}, 1),
    ("secp256k1", "window", 48, {"high_bits": 4, "low_bits": 4}, 1),
    ("P-256", "msb_zero", 48, {"zero_msb_bits": 8}, 1),
    ("P-256", "window", 48, {"high_bits": 4, "low_bits": 4}, 1),
    ("P-521", "msb_zero", 80, {"zero_msb_bits": 9}, 1),
    ("P-521", "msb_known", 80, {"known_bits": 9}, 1),
    ("secp256k1", "msb_zero", 20, {"zero_msb_bits": 4}, 1),
]


def log2_int(x: int) -> float:
    """log2 của số nguyên lớn bất kỳ (không tràn float khi x > 2^1024)."""
    if x <= 0:
        return float("-inf")
    bits = x.bit_length()
    if bits <= 1000:
        return math.log2(x)
    return math.log2(x >> (bits - 1000)) + (bits - 1000)


def det_log2(n: int, m: int, beff: int) -> float:
    """log2 det(L) của lattice HNP dựng trong `lattice.build_matrix` (công thức chính xác)."""
    return (2 * m + 1) * log2_int(n) + 2 * log2_int(beff)


def _row_log2_norm(matrix, row: int) -> float:
    return 0.5 * log2_int(sum(int(matrix[row, j]) ** 2 for j in range(matrix.ncols)))


def basis_stats(matrix, n: int, beff: int, key: int | None = None) -> dict:
    """Đo cơ sở đã rút gọn: ‖b‖ ngắn nhất, log2 det, hệ số Hermite gốc đo được (+ hàng khoá nếu có)."""
    dim = matrix.nrows
    m = dim - 2
    log2_norm = min(_row_log2_norm(matrix, i) for i in range(dim))
    log2_det = det_log2(n, m, beff)
    out = {
        "shortest_row_log2_norm": round(log2_norm, 3),
        "log2_det": round(log2_det, 3),
        # ‖b‖ = δ^dim · det^(1/dim)  ⇒  log2 δ = (log2‖b‖ − log2 det / dim) / dim
        "root_hermite_factor": round(2 ** ((log2_norm - log2_det / dim) / dim), 6),
        "key_row_log2_norm": None,
        "key_row_root_hermite": None,
    }
    if key is not None:
        # Every row whose last two coordinates are (±beff·key, ±n·beff) is a key row. A reduced basis can
        # hold several of them (e.g. +beff·d and −beff·d rows that are not negatives of each other), so the
        # SHORTEST matching row is reported instead of the first one found.
        norms = [_row_log2_norm(matrix, i) for i in range(dim)
                 if abs(int(matrix[i, m + 1])) == n * beff and abs(int(matrix[i, m])) == beff * key]
        if norms:
            kn = min(norms)
            out["key_row_log2_norm"] = round(kn, 3)
            out["key_row_root_hermite"] = round(2 ** ((kn - log2_det / dim) / dim), 6)
    return out


_MODELS = ("msb_zero", "msb_known", "lsb_known", "window")


def _error_row(c, curve: str, model: str, params: dict, count: int, seed: int, error: str,
               seconds: float | None = None) -> dict:
    """Hàng 'không đo được': giữ các cột định danh, thay các cột đo bằng `error` (`seconds` = None khi
    chưa gọi tới `recover_hnp`)."""
    if model == "msb_zero":
        leaked = params.get("zero_msb_bits")
    elif model in ("msb_known", "lsb_known"):
        leaked = params.get("known_bits")
    else:
        leaked = params.get("high_bits", 0) + params.get("low_bits", 0)
    return {
        "curve": curve,
        "curve_bits": c.n.bit_length(),
        "model": model,
        "leak_params": dict(params),
        "n_signatures": count,
        "leaked_bits": leaked,
        "seed": seed,
        "error": error,
        "seconds": seconds,
        "candidate": False,
        "recovered": False,
    }


def profile_case(curve: str, model: str, count: int, params: dict, seed: int,
                 recenter: bool = True) -> dict:
    """Một dòng hồ sơ: sinh dữ liệu, giải, đo thời gian + cơ sở. Không ghi ra đĩa.

    Cấu hình không dựng được instance/lattice trả về hàng có `error` (xem `_error_row`), không ném ngoại lệ.
    """
    c = load_d1()[curve]
    if model not in _MODELS:  # pragma: no cover - danh sách model là cố định
        raise ValueError(f"unknown leak model: {model}")
    try:
        if model == "msb_zero":
            d, Q, sigs = biased_signatures(c, count, params["zero_msb_bits"], seed)
            t, a, B = hnp_from_msb(c, sigs, params["zero_msb_bits"])
            leaked = params["zero_msb_bits"]
        elif model == "msb_known":
            d, Q, sigs, meta = sign_msb_known(c, count, params["known_bits"], seed)
            t, a, B = hnp_from_window(c, sigs, meta["known_vals"], meta["known_bits"], [0] * len(sigs), 0)
            leaked = meta["known_bits"]
        elif model == "lsb_known":
            d, Q, sigs, meta = sign_lsb_known(c, count, params["known_bits"], seed)
            t, a, B = hnp_from_window(c, sigs, [0] * len(sigs), 0, meta["known_vals"], meta["known_bits"])
            leaked = meta["known_bits"]
        else:  # window
            d, Q, sigs, meta = sign_window(c, count, params["high_bits"], params["low_bits"], seed)
            t, a, B = hnp_from_window(c, sigs, meta["high_vals"], meta["high_bits"],
                                      meta["low_vals"], meta["low_bits"])
            leaked = meta["high_bits"] + meta["low_bits"]
    except ValueError as exc:
        # Cấu hình không dựng được instance/lattice (cửa sổ rò rỉ không chừa bit ẩn nào, zero_msb_bits ≥
        # bitlen(n), ...): báo hàng `error` thay vì ném ngoại lệ, để profile_all/main vẫn ghi được bảng.
        return _error_row(c, curve, model, params, count, seed, f"{type(exc).__name__}: {exc}")

    m = len(t)
    started = time.perf_counter()
    found, meta = recover_hnp(c, Q, t, a, B, recenter=recenter, keep_matrix=True)
    seconds = time.perf_counter() - started
    if "lattice_dim" not in meta:
        # recover_hnp built no lattice (build_matrix rejected the bound): there is nothing to measure,
        # so report an error row instead of raising KeyError on meta["lattice_dim"].
        return _error_row(c, curve, model, params, count, seed, meta.get("error", "no lattice built"),
                          seconds=round(seconds, 4))
    _M, beff = build_matrix(c.n, t, a, B, recenter)
    row = {
        "curve": curve,
        "curve_bits": c.n.bit_length(),
        "model": model,
        "leak_params": dict(params),     # e.g. {"high_bits": 4, "low_bits": 4} — the table prints the split from here
        "n_signatures": m,
        "leaked_bits": leaked,
        "seed": seed,
        "lattice_dim": meta["lattice_dim"],
        "bound_bits": meta["bound_bits"],
        "recentered": meta["recentered"],
        "reduction": meta["reductions"],
        "lll_delta": float(LLL.DEFAULT_DELTA),
        "seconds": round(seconds, 4),
        **basis_stats(meta["matrix"], c.n, beff, key=found),
        "candidate": found is not None,      # candidate đã được xác minh d·G == Q bên trong recover_hnp
        "recovered": found == d,
    }
    return row


def profile_all(cases: list[tuple] | None = None) -> list[dict]:
    return [profile_case(*case) for case in (cases if cases is not None else CASES)]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="lab.track_e.experiments.lattice_profile")
    ap.add_argument("--runs-root", type=Path, default=REPO_ROOT / "runs")
    a = ap.parse_args(argv)
    rows = profile_all()
    # new_run_dir (like every other Track E/F writer) never reuses a directory: two runs started in the
    # same second must not overwrite each other's lattice_profile.json.
    out_dir = new_run_dir(Path(a.runs_root) / "track-e")
    doc = {
        "schema_version": 1,
        "description": "Track E lattice profile: dimension / wall time / root Hermite factor per leak model. "
                       "Synthetic signatures from the lab signer; candidates verified with d*G == Q.",
        "generated_at": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
        "generated_by": "python -m lab.track_e.experiments.lattice_profile (ecclab/lab image)",
        "lll_delta_source": "fpylll LLL.DEFAULT_DELTA (the parameter LLL.reduction actually uses)",
        "rows": rows,
    }
    (out_dir / "lattice_profile.json").write_text(json.dumps(doc, indent=2) + "\n")
    print(json.dumps({"out": str(out_dir / "lattice_profile.json"),
                      "rows": [{k: r.get(k) for k in ("curve", "model", "n_signatures", "leaked_bits",
                                                      "lattice_dim", "seconds", "root_hermite_factor",
                                                      "key_row_log2_norm", "recovered", "error")} for r in rows]},
                     indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
