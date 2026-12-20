"""Track E — thí nghiệm ablation (khử biến) cho chuỗi tấn công lattice.

Ablation ở đây giữ cố định **mọi** thứ (đường cong, mô hình rò rỉ, số chữ ký, dữ liệu sinh từ cùng một
seed, cách kiểm chứng) và chỉ gỡ đúng **một** thành phần của chuỗi tấn công, rồi đo lại tỉ lệ thành công.
Đây là mảnh còn thiếu của hàng "Statistics" (cột Cao học) ở §14 bản đề cương Revised: đồ án đã có
khoảng tin cậy, phân bố, CPU cycles, thống kê rò rỉ và đánh giá chéo phiên bản; ablation là mảnh cuối.

Chuỗi tấn công được đo (bốn bước, tách rời được):

1. **dựng lattice** — cơ sở CVP của HNP, đúng công thức `lab/track_e/crosscheck.py::independent_recover`
   (hàng `0..m-1` là `S·n` trên đường chéo, hàng `m` mang `S·t_i` và `B`, target là
   `S·((B/2 − a_i) mod n)`), với `S` là hằng số tỉ lệ nguyên để toạ độ cuối (`B` cho mỗi đơn vị của `d`)
   cùng thứ nguyên với các toạ độ còn lại;
2. **rút gọn LLL** — `fpylll.LLL.reduction` (chính lời gọi mà `lab/track_e/lattice.py::recover_hnp` dùng);
3. **làm tròn Babai CVP** — nearest-plane trên cơ sở đã rút gọn, với GSO **chính xác** (`Fraction`, cùng
   thuật toán `crosscheck._gso`) để không mất chữ số trên modulus 256 bit;
4. **kiểm chứng** — `d·G == Q` do chính module này tính, độc lập với solver: solver chỉ trả ứng viên.

Ghi chú trung thực về quan hệ với solver sản xuất: `lab/track_e/lattice.py::recover_hnp` (đường đi sản
xuất của Track E) dùng nhúng Kannan và đọc ứng viên thẳng từ hàng cơ sở, **không** có bước Babai CVP tường
minh; bước 3 ở đây là cùng bài toán ở dạng CVP. Vì vậy `run_ablation` chạy thêm `recover_hnp` trên **cùng**
dữ liệu và ghi lại thành `production_crosscheck`, để bảng ablation có một mốc đối chiếu với solver sản xuất
thay vì tự nhận là "pipeline đầy đủ".

Mọi lần thất bại đều được giữ (`failures_kept = true`) và ghi theo từng seed trong `rows`; biến thể không
thu hồi được khoá là kết quả đúng của phép đo, không phải lỗi. Khoảng tin cậy là Wilson 95% từ
`lab.common.stats.wilson_interval` — đúng hàm mà sweep Track E (`lab/track_e/experiments/run_e.py`) dùng.

Chạy: `python -m lab.track_e.ablation` → ghi
`docs/experiments/data/track-e-ablation-2026-12-20.json` và in bảng ra màn hình.
"""

from __future__ import annotations

import argparse
import json
import math
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from fractions import Fraction
from pathlib import Path

from lab.common.curves import load_d1
from lab.common.ec import Curve, Point, mul
from lab.common.stats import wilson_interval

# `fpylll` and the Track E solvers that need it are imported INSIDE the functions that actually run an
# attack, never at module level: `ablation_table()` only reads the committed result file, and the report
# generator (`lab.reporting.thesis`) calls it on hosts that have no C toolchain for `fpylll`/`cysignals`.

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_OUT = REPO_ROOT / "docs" / "experiments" / "data" / "track-e-ablation-2026-12-20.json"

#: Câu này đi vào tệp kết quả: dữ liệu là synthetic do chính bộ ký của lab sinh ra.
NOTE = "dữ liệu tổng hợp trong phòng lab; KHÔNG phải bằng chứng tái hiện CVE"

#: Cấu hình chính: cùng cấu hình mà sweep E05 của Track E đã dùng (msb_known, 8 bit biết, 40 chữ ký).
MAIN_CONFIG = {
    "curve": "secp256k1",
    "leak_model": "msb_known",
    "known_bits": 8,
    "count": 40,
    "seeds": list(range(1, 11)),
}

#: Cấu hình rẻ để test tái lập (đường cong toy, ít seed): chạy hết trong vài phần trăm giây.
CHEAP_CONFIG = {
    "curve": "toy32",
    "leak_model": "msb_known",
    "known_bits": 8,
    "count": 6,
    "seeds": [1, 2, 3],
}


@dataclass(frozen=True)
class _Ctx:
    """Một lần thử: dữ liệu công khai mà người giải được phép thấy, cộng `Q` để kiểm chứng."""

    curve: Curve
    seed: int
    Q: Point
    sigs: list
    known_vals: list
    known_bits: int


def _make_contexts(cfg: dict) -> list[_Ctx]:
    """Sinh dữ liệu MỘT lần cho mỗi seed; mọi biến thể chạy lại trên đúng dữ liệu này."""
    from lab.track_e.leak_models import sign_msb_known

    c = load_d1()[cfg["curve"]]
    out = []
    for seed in cfg["seeds"]:
        _d, Q, sigs, meta = sign_msb_known(c, cfg["count"], cfg["known_bits"], seed)
        out.append(_Ctx(curve=c, seed=seed, Q=Q, sigs=sigs, known_vals=meta["known_vals"],
                        known_bits=cfg["known_bits"]))
    return out


# --------------------------------------------------------------------------------------------
# Bước 1 — dựng lattice CVP
# --------------------------------------------------------------------------------------------
def _cvp_basis(n: int, t: list[int], a: list[int], B: int, scale: int):
    """Cơ sở CVP của HNP `k_i = a_i + t_i·d (mod n)`, `0 <= k_i < B`. Trả về `(M, target)`.

    Cùng công thức với `lab/track_e/crosscheck.py::independent_recover`, chỉ khác là `scale` (`S`) là
    tham số để biến thể `wrong_scale` đổi đúng một hằng số. `M` là `IntegerMatrix` (m+1)×(m+1).
    """
    from fpylll import IntegerMatrix

    m = len(t)
    M = IntegerMatrix(m + 1, m + 1)
    for i in range(m):
        M[i, i] = scale * n
        M[m, i] = scale * t[i]
    M[m, m] = B
    half = B // 2
    target = [scale * ((half - a[i]) % n) for i in range(m)] + [0]
    return M, target


# --------------------------------------------------------------------------------------------
# Bước 3 — làm tròn Babai (nearest plane), GSO chính xác
# --------------------------------------------------------------------------------------------
def _gram_schmidt(rows: list[list[int]]):
    """GSO chính xác trên `Fraction` — cùng thuật toán với `crosscheck._gso`, không mất chữ số."""
    m = len(rows)
    bs, mu = [], [[Fraction(0)] * m for _ in range(m)]
    for i in range(m):
        v = [Fraction(x) for x in rows[i]]
        for j in range(i):
            mu[i][j] = sum(Fraction(x) * y for x, y in zip(rows[i], bs[j])) / sum(y * y for y in bs[j])
            v = [x - mu[i][j] * y for x, y in zip(v, bs[j])]
        bs.append(v)
    return bs, mu


def _babai_nearest_plane(rows: list[list[int]], target: list[int]) -> list[int]:
    """Babai nearest-plane: điểm lưới gần `target` nhất, là tổ hợp nguyên của cơ sở đã rút gọn."""
    dim = len(rows)
    bs, mu = _gram_schmidt(rows)
    r = [sum(y * y for y in bs[i]) for i in range(dim)]
    proj = [Fraction(0)] * dim          # proj[j] = <w, b*_j> với w là phần dư hiện tại
    for j in range(dim):
        v = Fraction(sum(target[k] * rows[j][k] for k in range(dim)))
        for k in range(j):
            v -= mu[j][k] * proj[k]
        proj[j] = v
    w = [Fraction(x) for x in target]
    for i in range(dim - 1, -1, -1):
        # chính là bước LÀM TRÒN: nửa-lên tường minh — floor(x + 1/2). `round()` của Python làm tròn nửa-chẵn
        # (banker's) ở đúng .5, nên với nó kết quả ở các ca hoà phụ thuộc vào quy ước ngầm định của round().
        ci = math.floor(proj[i] / r[i] + Fraction(1, 2))
        if ci:
            w = [x - ci * Fraction(y) for x, y in zip(w, rows[i])]
            for j in range(i):
                proj[j] -= ci * mu[i][j] * r[j]
            proj[i] -= ci * r[i]
    return [int(target[k] - w[k]) for k in range(dim)]


def _closest_basis_row(rows: list[list[int]], target: list[int]) -> list[int]:
    """Biến thể `no_cvp`: KHÔNG làm tròn Babai, chỉ dùng cơ sở LLL — vector cơ sở đơn lẻ gần target nhất.

    Ứng viên vẫn được đọc ra và vẫn phải qua `d·G == Q`; khác biệt duy nhất so với `full` là không có
    tổ hợp nguyên (tức không có bước làm tròn) nào được thực hiện.
    """
    return min(rows, key=lambda r: sum((target[k] - r[k]) ** 2 for k in range(len(target))))


# --------------------------------------------------------------------------------------------
# Solver: chỉ trả ứng viên (không tự xác minh)
# --------------------------------------------------------------------------------------------
def _candidate(ctx: _Ctx, *, use_lll: bool = True, use_cvp: bool = True, scale: int | None = None,
               half: bool = False, known_bits: int | None = None) -> int | None:
    """Chạy chuỗi tấn công với đúng một thành phần bị gỡ/đổi. Trả về ứng viên `d` hoặc `None`."""
    from fpylll import LLL

    from lab.track_e.leak_models import hnp_from_window

    c = ctx.curve
    sigs, vals = ctx.sigs, ctx.known_vals
    if half:                                     # biến thể half_signatures: N/2 chữ ký
        keep = len(sigs) // 2
        sigs, vals = sigs[:keep], vals[:keep]
    if known_bits is None:
        known_bits = ctx.known_bits
    else:                                        # biến thể wrong_bound: khai báo sai số bit đã biết
        shift = ctx.known_bits - known_bits
        if shift < 0:
            raise ValueError("wrong_bound chỉ mô phỏng việc khai báo ÍT bit hơn thực tế")
        vals = [v >> shift for v in vals]

    t, a, B = hnp_from_window(c, sigs, vals, known_bits, [0] * len(sigs), 0)
    M, target = _cvp_basis(c.n, t, a, B, c.n if scale is None else scale)
    if use_lll:                                  # bước 2
        LLL.reduction(M)
    rows = [[int(M[i, j]) for j in range(M.ncols)] for i in range(M.nrows)]
    close = _babai_nearest_plane(rows, target) if use_cvp else _closest_basis_row(rows, target)
    if close[-1] % B:
        return None                              # không có ứng viên (đúng như independent_recover)
    return int(close[-1] // B) % c.n


def _v_full(ctx: _Ctx):
    return _candidate(ctx)


def _v_no_cvp(ctx: _Ctx):
    return _candidate(ctx, use_cvp=False)


def _v_no_lll(ctx: _Ctx):
    return _candidate(ctx, use_lll=False)


def _v_wrong_scale(ctx: _Ctx):
    return _candidate(ctx, scale=2 * ctx.curve.n)


def _v_wrong_scale_dropped(ctx: _Ctx):
    return _candidate(ctx, scale=1)


def _v_wrong_bound(ctx: _Ctx):
    return _candidate(ctx, known_bits=ctx.known_bits // 2)


def _v_half(ctx: _Ctx):
    return _candidate(ctx, half=True)


#: Mỗi biến thể: `id`, thành phần bị gỡ (`removed_component`) và lời gọi solver tương ứng (`solve`).
#: `solve` chỉ trả ứng viên; việc kiểm chứng `d·G == Q` làm ở `_run_variants`, ngoài bộ đếm thời gian.
VARIANTS = [
    {"id": "full", "removed_component": "không gỡ thành phần nào (pipeline đầy đủ — mốc so sánh)",
     "solve": _v_full},
    {"id": "no_cvp", "removed_component": "bước làm tròn Babai CVP (nearest-plane) trên cơ sở LLL",
     "solve": _v_no_cvp},
    {"id": "no_lll", "removed_component": "bước rút gọn LLL (dùng cơ sở thô)",
     "solve": _v_no_lll},
    {"id": "wrong_scale", "removed_component": "hằng số tỉ lệ S của lattice (nhân đôi: S = 2n)",
     "solve": _v_wrong_scale},
    {"id": "wrong_scale_dropped", "removed_component": "hằng số tỉ lệ S của lattice (bỏ hẳn: S = 1)",
     "solve": _v_wrong_scale_dropped},
    {"id": "wrong_bound", "removed_component": "sai số bit chưa biết (giả định biết 4 bit, thật là 8)",
     "solve": _v_wrong_bound},
    {"id": "half_signatures", "removed_component": "một nửa số chữ ký (N/2)",
     "solve": _v_half},
]


def _run_variants(ctxs: list[_Ctx]) -> list[dict]:
    """Chạy mọi biến thể trên cùng dữ liệu; giữ MỌI lần thất bại. Không ghi ra đĩa."""
    c = ctxs[0].curve
    out = []
    for v in VARIANTS:
        rows, total = [], 0.0
        for ctx in ctxs:
            started = time.perf_counter()
            cand = v["solve"](ctx)                       # solver chỉ trả ứng viên
            elapsed = time.perf_counter() - started
            total += elapsed
            # Kiểm chứng độc lập bằng toán: không tin lời khai của solver.
            verified = cand is not None and 0 < cand < c.n and mul(c, cand, c.G) == ctx.Q
            rows.append({"seed": ctx.seed, "candidate": cand is not None, "verified": bool(verified),
                         "seconds": round(elapsed, 4)})
        trials = len(rows)
        successes = sum(r["verified"] for r in rows)
        lo, hi = wilson_interval(successes, trials)
        out.append({
            "id": v["id"],
            "removed_component": v["removed_component"],
            "trials": trials,
            "successes": successes,
            "success_rate": successes / trials,
            "ci_low": round(lo, 4),
            "ci_high": round(hi, 4),
            "failures_kept": True,
            "seconds": round(total, 4),
            "rows": rows,
        })
    return out


def _production_crosscheck(ctxs: list[_Ctx]) -> dict:
    """Đối chiếu với solver sản xuất `recover_hnp` trên CÙNG dữ liệu (không phải một biến thể ablation)."""
    from lab.track_e.lattice import recover_hnp
    from lab.track_e.leak_models import hnp_from_window

    c = ctxs[0].curve
    rows = []
    for ctx in ctxs:
        t, a, B = hnp_from_window(c, ctx.sigs, ctx.known_vals, ctx.known_bits, [0] * len(ctx.sigs), 0)
        cand, _meta = recover_hnp(c, ctx.Q, t, a, B, recenter=True)
        rows.append({"seed": ctx.seed, "verified": bool(cand is not None and 0 < cand < c.n
                                                        and mul(c, cand, c.G) == ctx.Q)})
    return {"solver": "lab.track_e.lattice.recover_hnp (nhúng Kannan + LLL, có recentering)",
            "trials": len(rows), "successes": sum(r["verified"] for r in rows), "rows": rows}


def _parameters(cfg: dict, lattice_dim: int) -> dict:
    from fpylll import LLL

    return {
        "known_bits": cfg["known_bits"],
        "n_signatures": cfg["count"],
        "lattice_dim": lattice_dim,
        "scale_constant": "S = n (đúng); wrong_scale dùng S = 2n; wrong_scale_dropped dùng S = 1",
        "reduction": "fpylll LLL.reduction",
        "lll_delta": float(LLL.DEFAULT_DELTA),
        "cvp": "Babai nearest-plane, GSO chính xác (fractions.Fraction)",
        "verification": "d·G == Q, tính độc lập với solver",
        "ci": "Wilson 95% (lab.common.stats.wilson_interval), làm tròn 4 chữ số như sweep E05",
        "seconds": "tổng thời gian wall-clock của bước giải qua `trials` lần chạy; KHÔNG gồm bước kiểm chứng",
    }


def run_config(cfg: dict) -> dict:
    """Chạy toàn bộ biến thể cho một cấu hình. Trả về dict, KHÔNG ghi ra đĩa."""
    ctxs = _make_contexts(cfg)
    return {
        "curve": cfg["curve"],
        "leak_model": cfg["leak_model"],
        "parameters": _parameters(cfg, len(ctxs[0].sigs) + 1),
        "seeds": list(cfg["seeds"]),
        "variants": _run_variants(ctxs),
    }


def run_ablation(out_path=None) -> dict:
    """Chạy toàn bộ thí nghiệm (cấu hình chính + đối chiếu sản xuất + cấu hình rẻ) và ghi JSON."""
    ctxs = _make_contexts(MAIN_CONFIG)
    variants = _run_variants(ctxs)
    cheap = run_config(CHEAP_CONFIG)
    cheap["expected"] = {v["id"]: v["successes"] for v in cheap["variants"]}
    doc = {
        "generated_by": "python -m lab.track_e.ablation",
        "run_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "curve": MAIN_CONFIG["curve"],
        "leak_model": MAIN_CONFIG["leak_model"],
        "parameters": _parameters(MAIN_CONFIG, len(ctxs[0].sigs) + 1),
        "seeds": list(MAIN_CONFIG["seeds"]),
        "variants": variants,
        "note": NOTE,
        "production_crosscheck": _production_crosscheck(ctxs),
        "cheap_reference": cheap,
    }
    path = Path(out_path) if out_path is not None else DEFAULT_OUT
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return doc


def _display_path(path) -> str:
    p = Path(path)
    try:
        return p.resolve().relative_to(REPO_ROOT).as_posix()
    except ValueError:
        return p.as_posix()


def ablation_table(path=None) -> str:
    """Dựng bảng markdown từ tệp JSON kết quả (không gõ tay con số nào)."""
    src = Path(path) if path is not None else DEFAULT_OUT
    doc = json.loads(src.read_text(encoding="utf-8"))
    par = doc.get("parameters", {})
    lines = [
        "| Biến thể | Thành phần bị gỡ | trials | successes | success_rate | CI 95% (Wilson) | Thời gian (s) |",
        "|---|---|---|---|---|---|---|",
    ]
    for v in doc["variants"]:
        lines.append(
            f"| `{v['id']}` | {v['removed_component']} | {v['trials']} | {v['successes']} | "
            f"{v['success_rate']:.2f} | [{v['ci_low']:.4f}, {v['ci_high']:.4f}] | {v['seconds']:.2f} |"
        )
    lines += [
        "",
        f"Nguồn: `{_display_path(src)}` (sinh bởi `{doc['generated_by']}`, chạy lúc `{doc['run_at']}`). "
        f"Cấu hình: đường cong `{doc['curve']}`, mô hình rò rỉ `{doc['leak_model']}`, "
        f"{par.get('known_bits')} bit nonce đã biết, {par.get('n_signatures')} chữ ký, "
        f"{len(doc['seeds'])} seed, lattice chiều {par.get('lattice_dim')}. "
        f"`seconds` là tổng thời gian bước giải qua mọi lần chạy, không gồm bước kiểm chứng `d·G == Q`.",
        f"Ghi chú: {doc['note']}.",
    ]
    cross = doc.get("production_crosscheck")
    if cross:
        lines.append(
            f"Đối chiếu trên cùng dữ liệu: `{cross['solver']}` thu hồi được "
            f"{cross['successes']}/{cross['trials']} lần."
        )
    return "\n".join(lines)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m lab.track_e.ablation")
    ap.add_argument("--out", default=None, help="đường dẫn tệp JSON kết quả (mặc định: tệp đã commit)")
    args = ap.parse_args(argv)
    run_ablation(args.out)
    print(ablation_table(args.out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
