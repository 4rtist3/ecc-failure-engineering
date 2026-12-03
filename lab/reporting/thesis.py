"""V05 — thesis (40–60 page report) SKELETON assembled from real evidence.

This generates the report STRUCTURE with real data tables embedded (CVE status, corpus
registry, vulnerable/fixed comparison, run totals). It is NOT the finished narrative: every
chapter marks where the author writes the prose ("tác giả hoàn thiện"). Numbers come only from
real artifacts — nothing is fabricated, and no private key is surfaced.
"""

from pathlib import Path

from lab.reporting.before_after import comparison, render_markdown
from lab.reporting.portfolio import cve_summary, scan_runs, track_summary

CHAPTERS = [
    "Mở đầu",
    "Cơ sở lý thuyết ECC",
    "Mối đe doạ & thất bại triển khai",
    "Bốn track tấn công (D/E/F/G)",
    "Baseline A/B/C",
    "Sáu CVE historical",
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


def build_thesis(root: Path) -> str:
    root = Path(root)
    d7 = root / "data" / "public-corpus" / "D7"
    reg = root / "data" / "public-corpus" / "registry.json"
    runs = scan_runs(root / "runs")
    tsum = track_summary(runs)

    out = ["# Báo cáo: ECC Cryptanalysis & Implementation Failure Engineering",
           "\n**Khung báo cáo 40–60 trang** — cấu trúc + bảng số **thật** từ artifact. Văn xuôi diễn giải "
           "do tác giả hoàn thiện. Mọi số liệu truy được tới `runs/` và `data/public-corpus/`; không chứa "
           "private key.\n"]

    out.append(f"\n## {CHAPTERS[0]}\n\nBối cảnh, mục tiêu, phạm vi (sàn swap EVM cục bộ + lab ECC 4 track + 6 CVE).\n")
    out.append(_AUTHOR)

    out.append(f"\n## {CHAPTERS[1]}\n\nĐường cong elliptic, ECDLP, ECDH, ECDSA, HNP.\n")
    out.append(_AUTHOR)

    out.append(f"\n## {CHAPTERS[2]}\n\nPhân loại thất bại triển khai: invalid-curve, small-subgroup, biased-nonce, "
               "timing, signature malleability.\n")
    out.append(_AUTHOR)

    out.append(f"\n## {CHAPTERS[3]}\n\nTrack D (invalid-curve/subgroup), E (HNP biased nonce), F (timing), "
               "G (verifier policy). Tổng hợp run theo track:\n")
    rows = "".join(f"| {t} | {sum(st.values())} | {st} |\n" for t, st in sorted(tsum.items()))
    out.append("| track | tổng run | theo status |\n|---|---|---|\n" + rows)
    out.append(_AUTHOR)

    out.append(f"\n## {CHAPTERS[4]}\n\nBaseline A (ECDLP toy), B (weak curve Pohlig–Hellman), C (nonce reuse).\n")
    out.append(_AUTHOR)

    out.append(f"\n## {CHAPTERS[5]}\n\nSáu CVE historical với trạng thái thực và so sánh vulnerable/fixed:\n")
    out.append(_cve_table(d7))
    out.append("\n### So sánh vulnerable/fixed\n")
    out.append(render_markdown(comparison(d7)))
    out.append(_AUTHOR)

    out.append(f"\n## {CHAPTERS[6]}\n\nCorpus D1–D7 (nhãn historical/synthetic/ctf-style), backup/restore, "
               "clean-rebuild, compose profiles, CI.\n")
    out.append(_registry_table(reg))
    out.append(_AUTHOR)

    out.append(f"\n## {CHAPTERS[7]}\n\nThống kê: success rate theo N/Q, CI 95%, p-value, đo trước/sau vá cùng ngân sách "
               f"(xem các gate Q0–Q6). Tổng số run: {len(runs)}.\n")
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
