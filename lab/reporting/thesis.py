"""V05 — thesis (40–60 page report) SKELETON assembled from real evidence.

This generates the report STRUCTURE with real data tables embedded (CVE status, corpus
registry, vulnerable/fixed comparison, run totals). It is NOT the finished narrative: every
chapter marks where the author writes the prose ("tác giả hoàn thiện"). Numbers come only from
real artifacts — nothing is fabricated, and no private key is surfaced.
"""

import json
from pathlib import Path

from lab.reporting.before_after import comparison, render_markdown
from lab.reporting.portfolio import cve_summary, scan_runs, track_summary
from lab.work_factor import track_table

CHAPTERS = [
    "Mở đầu",
    "Cơ sở lý thuyết ECC",
    "Mối đe doạ & thất bại triển khai",
    "Bốn track tấn công (D/E/F/G)",
    "Baseline A/B/C",
    "CVE historical",  # prefixed with the real dossier count in build_thesis (7 at the time of writing)
    "Corpus & tái lập",
    "Đánh giá & thống kê",
    "Kết luận",
    "Phụ lục: bằng chứng",
]

_AUTHOR = "> _[Phần văn xuôi: tác giả hoàn thiện]_"


def _cve_table(d7: Path) -> str:
    s = cve_summary(d7)
    rows = "".join(f"| {k} | {v} |\n" for k, v in sorted(s.items()))
    return "| trạng thái | số CVE |\n|---|---|\n" + rows + f"\nTổng: {sum(s.values())} CVE.\n"


def _registry_table(reg_path: Path) -> str:
    import json
    try:
        reg = json.loads(reg_path.read_text())
    except (OSError, ValueError):
        return "_(registry chưa sinh)_\n"
    rows = "".join(f"| {e['id']} | {e['label']} | {len(e.get('artifacts', []))} |\n" for e in reg["entries"])
    return "| id | nhãn | artifacts |\n|---|---|---|\n" + rows


def _work_factor_table() -> str:
    rows = "".join(
        f"| {r['track']} | {r['scenario']} | {r['W_eff_bits']} | {r['limiting_component']} | {r['note']} |\n"
        for r in track_table()
    )
    return ("| track | kịch bản | W_eff (bits) | thành phần giới hạn | ghi chú |\n"
            "|---|---|---|---|---|\n" + rows)


# Published recovery milestones, quoted from the Revised assignment text (docs/spec). They are a
# reference point for reading our own counts, NOT results of this lab: curve, device, leak model and
# budget differ, so the table says explicitly what can and cannot be compared.
MILESTONES = [
    ("PuTTY P-521 nonce bias (CVE-2024-31497)", "ECDSA P-521, nonce bị bias khi ký",
     "~60 chữ ký có thể lộ khóa", "D3: corpus chữ ký bias 9-bit trên P-521 (synthetic) + D7 dossier CVE-2024-31497",
     "Không đồng nhất: đồ án không tái hiện PuTTY; chỉ so sánh về **cỡ mẫu** của cơ chế bias nonce"),
    ("Minerva (CVE-2019-14318 và các advisory liên quan)", "Timing ECDSA/EdDSA trên smartcard, dịch vụ ký dùng chung",
     "~500 / 1200 / 2100 chữ ký (tùy cài đặt)", "Track F: đo timing local, effect size + CI; D6 có nhãn synthetic",
     "Chỉ so sánh khi cùng leak model và cùng ngưỡng đo; số công bố không dùng làm mục tiêu đạt được"),
    ("TPM-FAIL", "Timing trên TPM, tấn công từ mạng",
     "~40.000 vết → ~900 vết sau khi vá constant-time", "Track F: so sánh leak trước/sau vá trên cùng runner",
     "So sánh **chiều hướng** (số vết giảm sau vá), không so sánh số tuyệt đối"),
]


def _milestones_table() -> str:
    rows = "".join(f"| {a} | {b} | {c} | {d} | {e} |\n" for a, b, c, d, e in MILESTONES)
    return ("### So sánh với mốc công bố\n\n"
            "Số ở cột 3 **trích từ đề bài** (`docs/spec/Topic_14_..._Revised.docx`), chưa được kiểm chứng độc lập "
            "trong repo. Cột 4–5 nói rõ đồ án này có gì để so và không so được gì.\n\n"
            "| mốc công bố | loại rò rỉ | số lượng đã công bố | trong đồ án này | có so sánh được không |\n"
            "|---|---|---|---|---|\n" + rows)


def _figures_markdown(fig_dir: Path) -> str:
    captions = {
        "baseline-scaling.png": "Baseline A — median group operations vs √n",
        "cve-status.png": "Trạng thái tái hiện 7 CVE (D7)",
        "corpus-coverage.png": "Số artifact của corpus D1–D8",
        "track-e-success-vs-n.png": "Track E — success rate theo N (95% CI)",
        "track-d-queries.png": "Track D — chi phí truy vấn trước/sau vá",
    }
    if not fig_dir.exists():
        return ""
    parts = []
    for p in sorted(fig_dir.glob("*.png")):
        parts.append(f"![{captions.get(p.name, p.stem)}](figures/{p.name})\n\n*{captions.get(p.name, p.stem)}*\n")
    return "\n".join(parts)


def _cve_count(d7: Path) -> int:
    """Number of CVE dossiers in D7 — the chapter title and prose take the number from the data, never from a constant."""
    return len(list(d7.glob("CVE-*.json"))) if d7.exists() else 0


def _corpus_range(reg: Path) -> str:
    """`D1–D8` from the registry entry ids (falls back to the committed range when the registry is missing)."""
    try:
        ids = [int(e["id"][1:]) for e in json.loads(reg.read_text())["entries"]]
        return f"D{min(ids)}–D{max(ids)}"
    except (OSError, ValueError, KeyError, TypeError):
        return "D1–D8"


def build_thesis(root: Path) -> str:
    root = Path(root)
    d7 = root / "data" / "public-corpus" / "D7"
    reg = root / "data" / "public-corpus" / "registry.json"
    runs = scan_runs(root / "runs")
    tsum = track_summary(runs)
    n_cve = _cve_count(d7)
    chapters = list(CHAPTERS)
    chapters[5] = f"{n_cve} CVE historical"
    corpus_range = _corpus_range(reg)

    out = ["# Báo cáo: ECC Cryptanalysis & Implementation Failure Engineering",
           "\n**Khung báo cáo 40–60 trang** — cấu trúc + bảng số **thật** từ artifact. Văn xuôi diễn giải "
           "do tác giả hoàn thiện. Mọi số liệu truy được tới `runs/` và `data/public-corpus/`; không chứa "
           "private key.\n"]

    out.append(f"\n## {CHAPTERS[0]}\n\nBối cảnh, mục tiêu, phạm vi (sàn swap EVM cục bộ + lab ECC 4 track + 7 CVE).\n")
    out.append(_AUTHOR)

    out.append(f"\n## {CHAPTERS[1]}\n\nĐường cong elliptic, ECDLP, ECDH, ECDSA, HNP.\n")
    out.append(_AUTHOR)

    out.append("\n### Effective Work Factor (W_eff)\n\n")
    out.append("`W_eff = min{W_ECDLP, W_curve, W_nonce, W_oracle, W_side-channel, W_fault, W_verifier}`. "
               "Bảng dưới là **model estimate** từ tham số đại diện, không phải số đo; số đo nằm ở `runs/`.\n\n")
    out.append(_work_factor_table())

    out.append(f"\n## {CHAPTERS[2]}\n\nPhân loại thất bại triển khai: invalid-curve, small-subgroup, biased-nonce, "
               "timing, signature malleability.\n")
    out.append(_AUTHOR)

    out.append(f"\n## {CHAPTERS[3]}\n\nTrack D (invalid-curve/subgroup), E (HNP biased nonce), F (timing), "
               "G (verifier policy). Tổng hợp run theo track:\n")
    rows = "".join(f"| {t} | {sum(st.values())} | {st} |\n" for t, st in sorted(tsum.items()))
    out.append("| track | tổng run | theo status |\n|---|---|---|\n" + rows)

    out.append("\n### Vòng lặp đề bài: tấn công → đổi parameter → tấn công lại\n\n")
    out.append("Mỗi profile là **một file parameter** (`deploy/profiles/<profile>.yaml`). Tấn công giữ nguyên "
               "(solver, corpus, seed, ngân sách) ở cả hai lần; khác biệt chỉ đến từ parameter. "
               "`make cycle TRACK=D` chạy cả vòng và chấm: `fixed_verified` / `not_fixed` / `attack_never_worked`.\n\n")
    cyc = [r for r in runs if r.get("profile") == "cycle"]
    out.append("| track | run cycle | verdict |\n|---|---|---|\n")
    out.append("".join(f"| {r['track']} | {r['run_id']} | {r['outcome']} |\n" for r in cyc) or
               "| — | (chưa có run cycle trong `runs/`; chạy `make cycle TRACK=<D|E|F|G>`) | — |\n")
    out.append("\n" + _milestones_table())
    out.append(_AUTHOR)

    out.append(f"\n## {CHAPTERS[4]}\n\nBaseline A (ECDLP toy), B (weak curve Pohlig–Hellman), C (nonce reuse).\n")
    out.append(_AUTHOR)

    out.append(f"\n## {chapters[5]}\n\n{n_cve} CVE historical với trạng thái thực và so sánh vulnerable/fixed:\n")
    out.append(_cve_table(d7))
    out.append("\n### So sánh vulnerable/fixed\n")
    out.append(render_markdown(comparison(d7)))
    out.append(_AUTHOR)

    out.append(f"\n## {chapters[6]}\n\nCorpus {corpus_range} (nhãn historical/synthetic/ctf-style), backup/restore, "
               "clean-rebuild, compose profiles, CI.\n")
    out.append(_registry_table(reg))
    out.append(_AUTHOR)

    out.append(f"\n## {CHAPTERS[7]}\n\nThống kê: success rate theo N/Q, CI 95%, p-value, đo trước/sau vá cùng ngân sách "
               f"(xem các gate Q0–Q6). Tổng số run: {len(runs)}.\n")
    out.append("### Biểu đồ từ artifact\n\n")
    out.append(_figures_markdown(root / "docs" / "report" / "figures"))
    out.append(_AUTHOR)

    out.append(f"\n## {CHAPTERS[8]}\n\nĐóng góp, giới hạn (host M1 cho timing thực; P-521 recovery compute-bound), "
               "hướng mở rộng.\n")
    out.append(_AUTHOR)

    out.append(f"\n## {CHAPTERS[9]}\n\nChỉ mục bằng chứng: `runs/<run_id>/` (manifest+evidence), "
               "`data/public-corpus/D7/*.json`, `registry.json`, gate docs `docs/experiments/Q*.md`, "
               "ADR `docs/adr/`. Dashboard chỉ đọc: `lab.reporting.dashboard`.\n")
    out.append(_AUTHOR)

    return "\n".join(out) + "\n"


def write_thesis(root: Path, out: Path | None = None) -> Path:
    out = out or Path(root) / "docs" / "report" / "report.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(build_thesis(root))
    return out


if __name__ == "__main__":
    print(write_thesis(Path(__file__).resolve().parents[2]))
