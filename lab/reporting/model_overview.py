"""Mô hình tổng quát của đồ án (docs/report/figures/model-overview.{png,svg}).

Bốn khối, tất cả suy ra từ tệp trong repo — không con số nào gõ tay:

  A. Xương sống chín bước của mô hình (`ontology/system.yaml` → `chain`) đặt thành ma trận bước × track
     cho bốn track tấn công D/E/F/G.
  B. Thẻ đầu mỗi cột: kịch bản (`lab/work_factor.py::track_table`), control bị tắt và nơi thi hành
     (`ontology/system.yaml` → `controls`, `profiles`), tham số thật sự đổi so với `deploy/profiles/fixed.yaml`.
  C. W_eff = min(...) với thành phần giới hạn của từng track (`lab/work_factor.py::track_table`).
  D. Vòng lặp bằng chứng: profile → lab-switch → run/cycle → evidence → dashboard → báo cáo, kèm số đếm
     suy ra từ `evidence/run-index.json`, `data/public-corpus/registry.json` và `D7/summary.json`.

Mọi sự kiện viết tay (nhãn của vòng lặp, nghĩa tiếng Việt của từng bước) mang trích dẫn `(file, token)`
mà `lab/tests/test_model_overview.py` grep, nên hình không thể sống lâu hơn mã nó mô tả.

Chạy:  python -m lab.reporting.model_overview
"""
from __future__ import annotations

import json
import textwrap
from collections import Counter
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402  (backend must be set before pyplot is imported)
import yaml  # noqa: E402
from matplotlib.patches import FancyBboxPatch  # noqa: E402

from lab.reporting.architecture import (  # noqa: E402
    PALETTE,
    Z1,
    Z2,
    Z3,
    Z4,
    Z5,
    _canvas,
    anchor_text,
    arrow,
    check_overflow,
)
from lab.work_factor import track_table  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
FIG_DIR = ROOT / "docs" / "report" / "figures"
ONTOLOGY = ROOT / "ontology" / "system.yaml"
PROFILES = ROOT / "deploy" / "profiles"
RUN_INDEX = ROOT / "evidence" / "run-index.json"
REGISTRY = ROOT / "data" / "public-corpus" / "registry.json"
D7_SUMMARY = ROOT / "data" / "public-corpus" / "D7" / "summary.json"

TRACKS = ("D", "E", "F", "G")
#: Màu của từng khối, lấy lại bảng màu vùng tin cậy của `architecture.py` (hình cùng một bộ ngôn ngữ thị giác).
COLORS = {"asset": Z1, "track": Z3, "w_eff": Z4, "evidence": Z5, "loop": Z2}

#: Nghĩa tiếng Việt của chín bước trong `ontology/system.yaml` → `chain.steps` (khoá là tên bước trong tệp).
STEP_VI = {
    "System": "Hệ thống",
    "Asset/Key": "Tài sản / khóa",
    "Threat": "Mối đe doạ",
    "Requirement": "Yêu cầu",
    "Curve/Algorithm": "Đường cong / thuật toán",
    "Implementation": "Hiện thực",
    "Evidence": "Bằng chứng",
    "Mitigation": "Giảm thiểu",
    "Re-test": "Kiểm thử lại",
}

#: Vòng lặp bằng chứng: (nhãn trên hình, tệp, token phải còn trong tệp đó).
LOOP = [
    (["profile lỗi", "tắt đúng 1 control"], "deploy/profiles/D_missing_validation.yaml", "disabled_controls: [SEC-C01]"),
    (["make lab-switch", "đổi profile"], "Makefile", "lab-switch:"),
    (["make run-track", "make cycle"], "Makefile", "cycle:"),
    (["runs/ → evidence/", "run-index.json"], "evidence/extract_evidence.py", "run-index.json"),
    (["dashboard", "chỉ đọc"], "lab/reporting/dashboard.py", "read-only"),
    (["báo cáo", "sinh từ artifact"], "lab/reporting/thesis.py", "def build_thesis"),
]

OVERFLOW: list[str] = []  # texts that escaped their card on the last render (asserted empty by the tests)

# ----------------------------------------------------------------------------- dữ liệu (không gõ tay)


def load_model() -> dict:
    """Mọi thứ hình vẽ cần, đọc từ tệp. Trả về dict để test kiểm được từng phần."""
    onto = yaml.safe_load(ONTOLOGY.read_text(encoding="utf-8"))
    chain = onto["chain"]
    steps = list(chain["steps"])
    rows = {t: list(chain["tracks"][t]) for t in TRACKS}
    controls = {c["id"]: c for c in onto["controls"]}
    disables = {p["id"]: list(p["disables"]) for p in onto["profiles"]}

    w_rows = {r["track"]: r for r in track_table()}
    fixed = yaml.safe_load((PROFILES / "fixed.yaml").read_text(encoding="utf-8"))

    tracks = {}
    for t in TRACKS:
        try:
            profile = next(p for p, off in disables.items() if off and controls[off[0]]["track"] == t)
            control = controls[disables[profile][0]]
        except (StopIteration, KeyError) as exc:
            raise KeyError(f"ontology/system.yaml: không có profile lỗi nào tắt control của track {t}") from exc
        tracks[t] = {
            "profile": profile,
            "control": control["id"],
            "enforced_in": control["enforced_in"],
            "zone": control["zone"],
            "changed": changed_params(profile, fixed),
            "scenario": w_rows[t]["scenario"],
            "limiting": w_rows[t]["limiting_component"],
            "bits": w_rows[t]["W_eff_bits"],
            "unit": w_rows[t]["unit"],
            "measured": w_rows[t]["measured"],
            "chain": rows[t],
        }

    runs = json.loads(RUN_INDEX.read_text(encoding="utf-8"))["runs"]
    registry = json.loads(REGISTRY.read_text(encoding="utf-8"))["entries"]
    d7 = json.loads(D7_SUMMARY.read_text(encoding="utf-8"))
    cycles = [r for r in runs if r["profile"] == "cycle"]
    ids = [str(e.get("id", "")) for e in registry]
    try:
        corpus_range = f"D{min(int(i[1:]) for i in ids)}–D{max(int(i[1:]) for i in ids)}"
    except (TypeError, ValueError):  # id registry không phải số: giữ khoảng dạng chuỗi thay vì abort
        corpus_range = f"{min(ids)}–{max(ids)}" if ids else "—"
    evidence = {
        "runs": len(runs),
        "runs_by_track": Counter(r["track"] for r in runs),
        "cycles": len(cycles),
        "cycle_verdicts": Counter(r["outcome"] for r in cycles),
        "corpus": len(registry),
        "corpus_range": corpus_range,  # the range is read from the registry ids, never typed
        "d7": D7_SUMMARY.parent.name,
        "artifacts": sum(len(e["artifacts"]) for e in registry),
        "corpus_labels": Counter(e["label"] for e in registry),
        "cves": len(d7["cves"]),
        "cve_counts": Counter(d7["counts"]),
    }
    components = sorted({r["limiting_component"] for r in track_table()})
    return {"steps": steps, "tracks": tracks, "components": components, "evidence": evidence}


def changed_params(profile: str, fixed: dict) -> list[tuple[str, object, object]]:
    """Tham số của `deploy/profiles/<profile>.yaml` khác `fixed.yaml`, dạng (đường dẫn, giá trị, giá trị fixed).

    Duyệt hợp của hai tập khoá: khoá có trong `fixed.yaml` mà bị xoá khỏi profile vẫn được báo (giá trị
    `None`) thay vì biến mất lặng lẽ. Section không phải dict ở phía `fixed.yaml` thì không so được nên bỏ qua.
    """
    data = yaml.safe_load((PROFILES / f"{profile}.yaml").read_text(encoding="utf-8"))
    out: list[tuple[str, object, object]] = []
    for section in list(data) + [s for s in fixed if s not in data]:
        values, before_all = data.get(section), fixed.get(section)
        if not isinstance(before_all, dict):
            continue
        values = {} if values is None else values
        if not isinstance(values, dict):
            continue
        for key in list(values) + [k for k in before_all if k not in values]:
            if before_all.get(key) != values.get(key):
                out.append((f"{section}.{key}", values.get(key), before_all.get(key)))
    return out


def vi_num(value: float) -> str:
    """Số thập phân viết theo quy ước tiếng Việt (dấu phẩy), làm tròn một chữ số thập phân."""
    return f"{value:.1f}".replace(".", ",")


def vi_count(value: int) -> str:
    """Hàng nghìn viết bằng khoảng trắng thường (quy ước của văn xuôi báo cáo)."""
    return f"{value:,}".replace(",", " ")


# ----------------------------------------------------------------------------- hình


def _wrap(text: str, width_units: float, fontsize: float) -> list[str]:
    """Bọc dòng theo bề rộng ô (đơn vị hình = 9 pt). Hệ số 0,62 pt/ký tự là cận trên cho DejaVu Sans."""
    chars = max(8, int(width_units * 9 / (0.62 * fontsize)))
    return textwrap.wrap(text, chars) or [""]


def _card(ax, x, y, w, h, lines, key, title: str | None = None, title_fs=8.4, line_fs=7.2, fill="white"):
    """Một ô trắng (zorder 3 — đúng thứ `check_overflow` coi là card) với tiêu đề và các dòng."""
    _, edge = PALETTE[key]
    card = FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0,rounding_size=0.7", fc=fill, ec=edge, lw=1.1, zorder=3)
    ax.add_patch(card)
    ty = y + h - 0.9
    if title:
        anchor_text(ax.text(x + 1.1, ty, title, fontsize=title_fs, fontweight="bold", color="#111", va="top", ha="left", zorder=5), card)
        ty -= title_fs * 0.17 + 0.35
    if lines:
        anchor_text(
            ax.text(x + 1.1, ty, "\n".join(lines), fontsize=line_fs, color="#222", va="top", ha="left",
                    linespacing=1.32, zorder=5),
            card,
        )


def draw_model_overview(out_dir: Path = FIG_DIR) -> list[Path]:
    OVERFLOW.clear()  # mỗi lần vẽ tính lại từ đầu, không nối vào kết quả của lần vẽ trước
    model = load_model()
    steps, tracks, ev = model["steps"], model["tracks"], model["evidence"]
    W, H = 200, 130
    fig, ax = _canvas(W, H)
    plt.rcParams["font.family"] = "DejaVu Sans"
    plt.rcParams["svg.fonttype"] = "none"  # giữ chữ là chữ trong SVG (sửa được)

    ax.text(W / 2, H - 5, "Mô hình tổng quát đồ án Topic 14 — xương sống chín bước × bốn track tấn công",
            fontsize=15, fontweight="bold", ha="center", va="center")
    subtitle = (
        f"{len(steps)} bước × {len(TRACKS)} track · {ev['corpus']} corpus ({ev['corpus_range']}, {vi_count(ev['artifacts'])} artifact) · "
        f"{ev['cves']} hồ sơ CVE · {vi_count(ev['runs'])} run đã commit · {vi_count(ev['cycles'])} run cycle"
    )
    ax.text(W / 2, H - 9, subtitle, fontsize=8.8, color="#444", ha="center", va="center")

    # --- A/B: ma trận bước × track, cột trái là tên bước -------------------------------
    gutter_x, gutter_w = 4, 27
    col_x = [34 + i * 41.5 for i in range(len(TRACKS))]
    col_w = 39.5
    head_y, head_h = 102.6, 15
    step_head_y = 97.2
    row_h, pitch, top0 = 5.6, 6.4, 96.8

    _card(ax, gutter_x, step_head_y, gutter_w, 4.4, ["Bước (chain.steps)"], COLORS["asset"], line_fs=7.4)
    for i, t in enumerate(TRACKS):
        info = tracks[t]
        changed = " · ".join(f"{path}: {value} (fixed: {before})" for path, value, before in info["changed"])
        lines = [
            f"control tắt: {info['control']} — {info['enforced_in']}",
            f"profile: {info['profile']} · {changed}",
            f"W_eff: {info['limiting']} = {vi_num(info['bits'])} {info['unit']} (mô hình)",
            f"đo trong lab: {info['measured']}",
        ]
        wrapped: list[str] = []
        for line in lines:
            wrapped.extend(_wrap(line, col_w - 2.4, 7.6))
        _card(ax, col_x[i], head_y, col_w, head_h, wrapped, COLORS["track"], title=f"{t} · {info['scenario']}")

    for r, step in enumerate(steps):
        if step not in STEP_VI:
            raise KeyError(f"ontology/system.yaml: bước {step!r} chưa có nhãn tiếng Việt trong STEP_VI")
        y = top0 - r * pitch - row_h
        _card(ax, gutter_x, y, gutter_w, row_h, [STEP_VI[step]], COLORS["asset"], title=step, title_fs=8.4, line_fs=7.6)
        for i, t in enumerate(TRACKS):
            _card(ax, col_x[i], y, col_w, row_h, _wrap(tracks[t]["chain"][r], col_w - 2.4, 7.8), COLORS["track"])

    # --- C: W_eff ----------------------------------------------------------------------
    weff_y, weff_h = 26, 10
    comps = ", ".join(model["components"])
    per_track = " · ".join(f"{t} → {tracks[t]['limiting']} ({vi_num(tracks[t]['bits'])} {tracks[t]['unit']})" for t in TRACKS)
    _card(
        ax, 4, weff_y, W - 8, weff_h,
        _wrap(f"thành phần: {comps}", W - 12, 7.8) + _wrap(f"giới hạn theo track: {per_track}", W - 12, 7.8)
        + ["nguồn: lab/work_factor.py::track_table() — ước lượng mô hình, không phải số đo"],
        COLORS["w_eff"], title="W_eff = min(các thành phần) — công việc còn lại sau khi hệ thống có lỗi", title_fs=8.8,
    )

    # --- D: bằng chứng + vòng lặp -------------------------------------------------------
    ev_y, ev_h, ev_w = 14, 9, 46
    labels = ", ".join(f"{k} {v}" for k, v in sorted(ev["corpus_labels"].items()))
    cards = [
        ("Corpus " + ev["corpus_range"], [f"{ev['corpus']} tập · {vi_count(ev['artifacts'])} artifact", f"nhãn: {labels}"]),
        ("Run đã commit", [f"{vi_count(ev['runs'])} run trong evidence/run-index.json",
                           " · ".join(f"{t} {ev['runs_by_track'][t]}" for t in TRACKS)]),
        ("Cycle trước/sau vá", [f"{vi_count(ev['cycles'])} run profile cycle",
                                 " · ".join(f"{k} {v}" for k, v in sorted(ev["cycle_verdicts"].items()))]),
        ("Hồ sơ CVE (" + ev["d7"] + ")", [f"{ev['cves']} CVE",
                            " · ".join(f"{k} {v}" for k, v in sorted(ev["cve_counts"].items()))]),
    ]
    for i, (title, lines) in enumerate(cards):
        wrapped = []
        for line in lines:
            wrapped.extend(_wrap(line, ev_w - 2.4, 7.6))
        _card(ax, 4 + i * 48.5, ev_y, ev_w, ev_h, wrapped, COLORS["evidence"], title=title, title_fs=8.4)

    loop_y, loop_h = 3, 8
    chip_w = 29
    for i, (label, _file, _token) in enumerate(LOOP):
        x = 4 + i * (chip_w + 3.6)
        _card(ax, x, loop_y, chip_w, loop_h, label, COLORS["loop"], line_fs=7.8)
        if i:
            arrow(ax, (x - 3.6, loop_y + loop_h / 2), (x, loop_y + loop_h / 2), color="#1B2631", lw=1.4)

    problems = check_overflow(fig, ax)
    OVERFLOW.extend(f"[model-overview] {p}" for p in problems)

    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    written = []
    for suffix in ("png", "svg"):
        path = out_dir / f"model-overview.{suffix}"
        fig.savefig(path, dpi=170, bbox_inches="tight")
        written.append(path)
    plt.close(fig)
    return written


def write_model_overview(out_dir: Path = FIG_DIR) -> list[Path]:
    written = draw_model_overview(out_dir)  # draw_model_overview tự xoá OVERFLOW trước khi vẽ
    if OVERFLOW:
        raise SystemExit("model-overview overflow:\n" + "\n".join(OVERFLOW))
    return written


if __name__ == "__main__":
    for p in write_model_overview():
        print(p)
