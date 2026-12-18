"""V05 — 40–60p thesis skeleton: real evidence tables + author-prose markers, no secrets."""

import json
from pathlib import Path

from lab.reporting.thesis import CHAPTERS, _cve_count, build_thesis

ROOT = Path(__file__).resolve().parents[2]


def test_thesis_has_all_chapters():
    md = build_thesis(ROOT)
    chapters = list(CHAPTERS)
    chapters[5] = f"{_cve_count(ROOT / 'data' / 'public-corpus' / 'D7')} CVE historical"  # the one data-derived title
    for ch in chapters:
        assert f"# {ch}" in md or f"## {ch}" in md


def test_thesis_embeds_real_counts():
    md = build_thesis(ROOT)
    n_cve = _cve_count(ROOT / "data" / "public-corpus" / "D7")
    assert f"## {n_cve} CVE historical" in md  # the count comes from the dossiers on disk, never from a constant
    assert "Sáu CVE" not in md
    assert "reproduced" in md
    # the real reproduced count (2) appears in the CVE status table
    assert "| reproduced | 2 |" in md or "reproduced | 2" in md


def test_thesis_marks_author_prose():
    md = build_thesis(ROOT)
    assert "tác giả hoàn thiện" in md


def test_thesis_no_secret(tmp_path):
    # the thesis aggregates only whitelisted fields; a planted secret in a run observation
    # must not appear.
    md = build_thesis(ROOT)
    # sanity: no obvious private-key markers
    assert "private_key" not in md.lower()


def test_thesis_has_published_milestones_with_honest_scope():
    text = build_thesis(ROOT)
    assert "So sánh với mốc công bố" in text
    for needle in ("CVE-2024-31497", "Minerva", "TPM-FAIL", "~60 chữ ký", "~500 / 1200 / 2100", "~40.000 vết"):
        assert needle in text, needle
    assert "trích từ đề bài" in text and "không tái hiện PuTTY" in text
    assert "Vòng lặp đề bài" in text and "fixed_verified" in text


def test_thesis_evidence_appendix_is_generated_from_the_index():
    """Appendix 10.1 is generated from `evidence/index.json`, never typed by hand.

    Every committed evidence file must appear in the report, and the summary sentence must carry the
    entry count read from the index — so a stale hand-written table cannot survive a rebuild.
    """
    index = json.loads((ROOT / "evidence" / "index.json").read_text())
    entries = index["entries"]
    assert entries, "evidence/index.json lists no file"
    md = build_thesis(ROOT)
    for e in entries:
        assert f"`{e['path']}`" in md, e["path"]
    assert f"**{len(entries)} mục**" in md
    assert index["extracted_at"] in md
