"""V05 — thesis (40–60 page report) assembled from real evidence + the author's prose.

The report STRUCTURE with real data tables (CVE status, corpus registry, vulnerable/fixed
comparison, run totals, milestones, work factor, figures) is generated here; the narrative of
each chapter is read from `docs/report/prose/NN-*.md` (one file per chapter, sorted by the
numeric prefix) and appended where the author-prose marker used to sit. Prose may use the
tokens `{{CORPUS_RANGE}}`, `{{N_CVE}}`, `{{N_REPRODUCED}}`, `{{N_PARTIAL}}`, `{{N_LITERATURE}}`,
`{{N_BLOCKED}}`, `{{PENDING_TABLE}}` and the evidence tokens `{{EVIDENCE_TABLE}}`,
`{{EVIDENCE_SUMMARY}}`, `{{EVIDENCE_COUNTS}}`; every one of them is resolved from the data on
disk, and an unresolved `{{` aborts the build. Numbers come only from real artifacts — nothing
is fabricated, and no private key is surfaced.
"""

import json
import re
from collections import Counter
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

_PROSE_DIR = Path("docs") / "report" / "prose"

# A real marker is `<!-- PENDING:<key> -->` with a lowercase key; the generic prose mentions of the
# convention (`<!-- PENDING:... -->`, `<!-- PENDING:<khóa> -->`) deliberately do not match.
_PENDING_RE = re.compile(r"<!--\s*PENDING:([a-z0-9][a-z0-9-]*)\s*-->")

# What each open item would need, shown in the appendix table. A key that is not listed here is
# still reported (the table never hides a marker), just without a description.
_PENDING_NOTES = {
    "track-d-p256-crt-bits":
        "Số bit và không gian ứng viên khi ghép CRT trên một receiver P-256 thật (mục 4.1.4).",
    "track-e-sweep-n":
        "Sweep tỉ lệ thành công theo số chữ ký `N` quanh ngưỡng công bố, và hình `track-e-success-vs-n.png` (mục 4.2.5).",
    "track-e-lattice-timing":
        "Bảng thời gian giải lattice, số chiều và `δ` theo từng mô hình rò rỉ, kèm đối chiếu công cụ ngoài (mục 4.2.5).",
    "track-f-x86-64-pinned":
        "Phép đo chuẩn ở mức ~300 ns trên host Linux x86_64 có ghim nhân và tắt turbo (mục 4.3.6 và mục 6.4).",
    "d2-cpu-cycles":
        "Cột `cpu_cycles` của corpus D2 — chỉ còn `null` khi container đo không có `CAP_PERFMON` (mục 5.1.3).",
    "cve-2026-26007-sect-witness":
        "Witness off-subgroup thật trên binary pyca/cryptography (SECT) cho CVE-2026-26007 (mục 6.3.3).",
    "cve-2019-9155-build":
        "Bản dựng OpenPGP.js và một oracle thật để đưa hồ sơ CVE-2019-9155 về trạng thái đo được (mục 6.5).",
}


def _chapter_of(name: str) -> int | None:
    """`04-bon-track-tan-cong.md` -> 4 (1-based chapter number); None when the prefix is not numeric."""
    head = name.split("-", 1)[0]
    return int(head) if head.isdigit() else None


def _load_prose(root: Path) -> dict[int, str]:
    """Author prose per 1-based chapter number, read from `docs/report/prose/NN-*.md`."""
    d = Path(root) / _PROSE_DIR
    prose: dict[int, str] = {}
    if not d.is_dir():
        return prose
    for p in sorted(d.glob("*.md")):
        idx = _chapter_of(p.name)
        if idx is None or not 1 <= idx <= len(CHAPTERS):
            continue
        prose[idx] = p.read_text(encoding="utf-8").strip("\n")
    return prose


def _pending_table(prose: dict[int, str]) -> str:
    """Appendix table of every `<!-- PENDING:<key> -->` marker that is still in the prose.

    Generated from the prose itself, so the appendix can never drift from the body: when a marker is
    replaced by a real measurement, its row disappears on the next build.
    """
    found: dict[str, list[int]] = {}
    for idx, text in sorted(prose.items()):
        for key in _PENDING_RE.findall(text):
            if idx not in found.setdefault(key, []):
                found[key].append(idx)
    if not found:
        return "_(không còn marker `PENDING` nào trong văn xuôi)_"
    lines = ["| marker | chương | nội dung còn thiếu |", "|---|---|---|"]
    for key in sorted(found):
        chs = ", ".join(str(i) for i in found[key])
        note = _PENDING_NOTES.get(key, "_(chưa có mô tả trong generator)_")
        lines.append(f"| `<!-- PENDING:{key} -->` | {chs} | {note} |")
    return "\n".join(lines)


def _cve_table(d7: Path) -> str:
    s = cve_summary(d7)
    rows = "".join(f"| {k} | {v} |\n" for k, v in sorted(s.items()))
    return "| trạng thái | số CVE |\n|---|---|\n" + rows + f"\nTổng: {sum(s.values())} CVE.\n"


_EVIDENCE_INDEX = Path("evidence") / "index.json"
_EVIDENCE_MISSING = "_(chưa có `evidence/index.json` — chạy `python evidence/extract_evidence.py`)_"


def _evidence_index(root: Path) -> dict | None:
    """The committed evidence index, or None when it has not been extracted yet."""
    try:
        data = json.loads((Path(root) / _EVIDENCE_INDEX).read_text())
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("entries"), list):
        return None
    return data


def _group_int(n: int) -> str:
    """12345 -> `12 345` (thin-space grouping used in the Vietnamese prose)."""
    return f"{n:,}".replace(",", " ")


def _evidence_counts(idx: dict | None) -> str:
    if idx is None:
        return _EVIDENCE_MISSING
    kinds = Counter(str(e.get("kind", "?")) for e in idx["entries"])
    detail = ", ".join(f"{n} `{k}`" for k, n in sorted(kinds.items(), key=lambda kv: (-kv[1], kv[0])))
    return f"**{len(idx['entries'])} mục** ({detail})"


def _evidence_summary(root: Path) -> str:
    """One sentence describing the evidence index, generated from the index itself."""
    idx = _evidence_index(root)
    if idx is None:
        return _EVIDENCE_MISSING
    total = sum(int(e.get("size", 0)) for e in idx["entries"])

    def short(commit: object) -> str:
        text = str(commit or "")
        return f"{text[:8]}…" if len(text) > 8 else (text or "_(không ghi)_")

    return (f"Index có {_evidence_counts(idx)}, tổng dung lượng **{_group_int(total)} byte**; "
            f"`extracted_at = {idx.get('extracted_at')}`, `git_commit = {short(idx.get('git_commit'))}` "
            f"(nguồn `{idx.get('git_commit_source')}`), "
            f"`source_runs_git_commit = {short(idx.get('source_runs_git_commit'))}`, "
            f"`schema_validated = {str(idx.get('schema_validated')).lower()}`. "
            f"Chuỗi `selection` của index ghi: “{idx.get('selection')}”.")


def _evidence_table(root: Path) -> str:
    """Appendix table of every committed evidence file, generated from `evidence/index.json`."""
    idx = _evidence_index(root)
    if idx is None:
        return _EVIDENCE_MISSING
    lines = ["| # | đường dẫn trong `evidence/` | loại | kích thước (byte) | run / hồ sơ / kết quả |",
             "|---:|---|---|---:|---|"]
    for i, e in enumerate(idx["entries"], 1):
        if e.get("kind") == "run-manifest":
            meta = (f"`{e.get('run_id')}` — {e.get('track')} / `{e.get('profile')}` / `{e.get('outcome')}`")
        else:
            meta = "—"
        lines.append(f"| {i} | `{e['path']}` | {e.get('kind', '?')} | {e.get('size', 0)} | {meta} |")
    return "\n".join(lines)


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
     "~500 / 1200 / 2100 chữ ký (tùy cài đặt)", "Track F: đo timing local, effect size + CI; D6 có trace synthetic và record OpenSSL detection-level (null)",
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
    prose = _load_prose(root)
    csum = cve_summary(d7)

    def body(n: int) -> str:
        """Chapter n (1-based) narrative; falls back to the author-prose marker when the file is missing."""
        return prose.get(n, _AUTHOR)

    out = ["# Báo cáo: ECC Cryptanalysis & Implementation Failure Engineering",
           "\n**Khung báo cáo 40–60 trang** — cấu trúc + bảng số **thật** từ artifact. Văn xuôi diễn giải "
           "do tác giả hoàn thiện. Mọi số liệu truy được tới `runs/` và `data/public-corpus/`; không chứa "
           "private key.\n"]

    out.append(f"\n## {CHAPTERS[0]}\n\nBối cảnh, mục tiêu, phạm vi (sàn swap EVM cục bộ + lab ECC 4 track + {n_cve} CVE).\n")
    out.append(body(1))

    out.append(f"\n## {CHAPTERS[1]}\n\nĐường cong elliptic, ECDLP, ECDH, ECDSA, HNP.\n")
    out.append(body(2))

    out.append("\n### Effective Work Factor (W_eff)\n\n")
    out.append("`W_eff = min{W_ECDLP, W_curve, W_nonce, W_oracle, W_side-channel, W_fault, W_verifier}`. "
               "Bảng dưới là **model estimate** từ tham số đại diện, không phải số đo; số đo nằm ở `runs/`.\n\n")
    out.append(_work_factor_table())

    out.append(f"\n## {CHAPTERS[2]}\n\nPhân loại thất bại triển khai: invalid-curve, small-subgroup, biased-nonce, "
               "timing, signature malleability.\n")
    out.append(body(3))

    out.append(f"\n## {CHAPTERS[3]}\n\nTrack D (invalid-curve/subgroup), E (HNP biased nonce), F (timing), "
               "G (verifier policy). Tổng hợp run theo track:\n")
    rows = "".join(f"| {t} | {sum(st.values())} | {st} |\n" for t, st in sorted(tsum.items()))
    out.append("| track | tổng run | theo status |\n|---|---|---|\n" + rows)

    out.append("\n### Vòng lặp đề bài: tấn công → đổi parameter → tấn công lại\n\n")
    out.append("Mỗi profile là **một file parameter** (`deploy/profiles/<profile>.yaml`). Tấn công giữ nguyên "
               "(solver, corpus, seed, ngân sách) ở cả hai lần; khác biệt chỉ đến từ parameter. "
               "`make cycle TRACK=D` chạy cả vòng và chấm: `fixed_verified` / `not_fixed` / `attack_never_worked` / "
               "`inconclusive`.\n\n")
    cyc = [r for r in runs if r.get("profile") == "cycle"]
    out.append("| track | run cycle | verdict |\n|---|---|---|\n")
    out.append("".join(f"| {r['track']} | {r['run_id']} | {r['outcome']} |\n" for r in cyc) or
               "| — | (chưa có run cycle trong `runs/`; chạy `make cycle TRACK=<D|E|F|G>`) | — |\n")
    out.append("\n" + _milestones_table())
    out.append(body(4))

    out.append(f"\n## {CHAPTERS[4]}\n\nBaseline A (ECDLP toy), B (weak curve Pohlig–Hellman), C (nonce reuse).\n")
    out.append(body(5))

    out.append(f"\n## {chapters[5]}\n\n{n_cve} CVE historical với trạng thái thực và so sánh vulnerable/fixed:\n")
    out.append(_cve_table(d7))
    out.append("\n### So sánh vulnerable/fixed\n")
    out.append(render_markdown(comparison(d7)))
    out.append(body(6))

    out.append(f"\n## {chapters[6]}\n\nCorpus {corpus_range} (nhãn historical/synthetic/ctf-style), backup/restore, "
               "clean-rebuild, compose profiles, CI.\n")
    out.append(_registry_table(reg))
    out.append(body(7))

    out.append(f"\n## {CHAPTERS[7]}\n\nThống kê: success rate theo N/Q, CI 95%, p-value, đo trước/sau vá cùng ngân sách "
               f"(xem các gate Q1–Q6). Tổng số run: {len(runs)}.\n")
    out.append("### Biểu đồ từ artifact\n\n")
    out.append(_figures_markdown(root / "docs" / "report" / "figures"))
    out.append(body(8))

    out.append(f"\n## {CHAPTERS[8]}\n\nĐóng góp, giới hạn (host Linux aarch64 không đủ chuẩn ~300 ns cho CVE timing; "
               "P-521 recovery compute-bound; OpenSSL mới đo detection-level null trong D6, dossier `blocked`), "
               "hướng mở rộng.\n")
    out.append(body(9))

    out.append(f"\n## {CHAPTERS[9]}\n\nChỉ mục bằng chứng: `evidence/` (bản biên tập trong repo của `runs/<run_id>/`, "
               "manifest + artifact công khai, không ground truth), `data/public-corpus/D7/*.json`, `registry.json`, "
               "gate docs `docs/experiments/acceptance.md` (và `track-*.md`), ADR `docs/adr/`. "
               "Dashboard chỉ đọc: `lab.reporting.dashboard`.\n")
    out.append(body(10))

    md = "\n".join(out) + "\n"

    # Every token in the prose is resolved from the data on disk; an unresolved one is a build error,
    # never a placeholder shipped into the report.
    tokens = {
        "{{CORPUS_RANGE}}": corpus_range,
        "{{N_CVE}}": str(n_cve),
        "{{N_REPRODUCED}}": str(csum.get("reproduced", 0)),
        "{{N_PARTIAL}}": str(csum.get("partially_reproduced", 0)),
        "{{N_LITERATURE}}": str(csum.get("literature_only", 0)),
        "{{N_BLOCKED}}": str(csum.get("blocked", 0)),
        "{{PENDING_TABLE}}": _pending_table(prose),
        "{{EVIDENCE_TABLE}}": _evidence_table(root),
        "{{EVIDENCE_SUMMARY}}": _evidence_summary(root),
        "{{EVIDENCE_COUNTS}}": _evidence_counts(_evidence_index(root)),
    }
    for token, value in tokens.items():
        md = md.replace(token, value)
    if "{{" in md:
        left = sorted({m.group(0) for m in re.finditer(r"\{\{[^}\n]*\}\}?", md)})
        raise ValueError("unresolved token(s) in report: " + ", ".join(left))
    return md


def write_thesis(root: Path, out: Path | None = None) -> Path:
    out = out or Path(root) / "docs" / "report" / "report.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(build_thesis(root))
    return out


if __name__ == "__main__":
    print(write_thesis(Path(__file__).resolve().parents[2]))
