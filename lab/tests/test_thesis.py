"""V05 — 40–60p thesis skeleton: real evidence tables + author-prose markers, no secrets."""

import json
import re
from pathlib import Path

from lab.reporting.thesis import (
    CHAPTERS, _PENDING_NOTES, _cve_count, _load_prose, _milestones_table, build_thesis,
)

ROOT = Path(__file__).resolve().parents[2]


def test_thesis_has_all_chapters():
    md = build_thesis(ROOT)
    chapters = list(CHAPTERS)
    chapters[5] = f"CVE historical ({_cve_count(ROOT / 'data' / 'public-corpus' / 'D7')} CVE)"  # the one data-derived title
    for ch in chapters:
        assert f"# {ch}" in md or f"## {ch}" in md


def test_thesis_embeds_real_counts():
    md = build_thesis(ROOT)
    n_cve = _cve_count(ROOT / "data" / "public-corpus" / "D7")
    assert f"## CVE historical ({n_cve} CVE)" in md  # the count comes from the dossiers on disk, never from a constant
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

    # …and the guard has to bite: build the same report from a root whose committed run index carries a
    # planted key and raw observation payload, exactly the fields the whitelist exists to keep out.
    planted_key = "0x" + "deadbeef" * 8
    planted_payload = "PLANTED-OBSERVATION-PAYLOAD"
    (tmp_path / "data").symlink_to(ROOT / "data", target_is_directory=True)
    (tmp_path / "docs").symlink_to(ROOT / "docs", target_is_directory=True)
    (tmp_path / "lab").symlink_to(ROOT / "lab", target_is_directory=True)  # the report counts its own guard tests
    ev = tmp_path / "evidence"
    ev.mkdir()
    (ev / "extract_evidence.py").symlink_to(ROOT / "evidence" / "extract_evidence.py")  # a clone ships the extractor
    (ev / "index.json").write_text(json.dumps({"entries": [], "extracted_at": "2026-01-01T00:00:00Z"}))
    (ev / "run-index.json").write_text(json.dumps({"runs": [{
        "run_id": "D-planted", "track": "D", "profile": "cycle", "status": "completed", "outcome": "recovered",
        "private_key": planted_key, "d": planted_key, "observations": [planted_payload],
        "attack_succeeded": True, "sample_count": 1, "controls": {"disabled": ["SEC-C01"]},
        "created_at": "2026-01-01T00:00:00+00:00", "source_type": "synthetic", "curve": "toy", "build": "lab"}]}))
    planted = build_thesis(tmp_path)
    for secret in (planted_key, planted_payload, "private_key", "observations"):
        assert secret not in planted, secret
    assert "D-planted" in planted, "the run itself is still listed — only its payload is withheld"


def test_registry_artifact_count_is_generated_not_typed():
    """The corpus artifact count comes from `registry.json`, never from a number typed into the prose."""
    reg = json.loads((ROOT / "data" / "public-corpus" / "registry.json").read_text())
    expected = sum(len(e.get("artifacts", [])) for e in reg["entries"])
    assert expected > 0
    assert "{{REGISTRY_ARTIFACTS}}" in _load_prose(ROOT)[9], "chương 9 phải dùng token, không gõ tay số artifact"
    md = build_thesis(ROOT)
    assert f"gồm {expected} artifact" in md
    assert "{{" not in md


def test_thesis_has_published_milestones_with_honest_scope():
    text = build_thesis(ROOT)
    assert "So sánh với mốc công bố" in text
    for needle in ("CVE-2024-31497", "Minerva", "TPM-FAIL", "~60 chữ ký", "~500 / 1200 / 2100", "~40.000 chữ ký"):
        assert needle in text, needle
    # the published figures live in the Master proposal, not in the Revised assignment, and the proposal
    # itself flags the Minerva/TPM-FAIL numbers as unverified
    assert "Proposal_Master_Topic14_ECC_Format_v2.docx" in text
    assert "trích từ bản đề xuất" in text and "không tái hiện PuTTY" in text
    assert "Vòng lặp đề bài" in text and "fixed_verified" in text
    # the table must not go back to quoting traces or a constant-time patch that the source never mentions
    table = _milestones_table()
    assert "~40.000 chữ ký" in table and "Minerva giảm còn ~900 chữ ký" in table
    assert "vết" not in table and "constant-time" not in table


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


def test_evidence_provenance_is_generated_not_typed():
    """The §8.5 evidence row quotes the extraction commit; it must come from `evidence/index.json`, never from
    the prose — `git_commit` changes on every re-extraction, so a typed value goes stale silently."""
    chapter8 = _load_prose(ROOT)[8]
    assert "{{EVIDENCE_COUNTS}}" in chapter8 and "{{EVIDENCE_PROVENANCE}}" in chapter8
    idx = json.loads((ROOT / "evidence" / "index.json").read_text())
    md = build_thesis(ROOT)
    assert f"`git_commit = {idx['git_commit'][:8]}…" in md
    assert f"`source_runs_git_commit = {idx['source_runs_git_commit'][:8]}…" in md


def test_committed_report_is_exactly_what_the_generator_produces():
    """`report.md` is generated, never hand-edited: a rebuild must be byte-identical."""
    assert (ROOT / "docs" / "report" / "report.md").read_text() == build_thesis(ROOT)


def test_report_is_reproducible_from_a_clean_clone(tmp_path):
    """A clean clone has no `runs/` (gitignored) — the report must not depend on it.

    The temp root symlinks every committed input (data/docs/evidence/lab — `lab/` because §10.3 counts the
    guard tests from disk) and deliberately has no `runs/`, so this fails the moment the generator reaches
    for a live run directory again.
    """
    for name in ("data", "docs", "evidence", "lab"):
        (tmp_path / name).symlink_to(ROOT / name, target_is_directory=True)
    assert not (tmp_path / "runs").exists()
    assert build_thesis(tmp_path) == build_thesis(ROOT)


def test_reported_word_count_is_the_real_word_count():
    """The header states the length of the document it is part of — measured, not remembered."""
    md = build_thesis(ROOT)
    stated = re.search(r"Báo cáo dài \*\*([\d ]+) từ\*\*", md)
    assert stated, "header phải ghi số từ của chính báo cáo"
    assert int(stated.group(1).replace(" ", "")) == len(md.split())


def test_pending_notes_have_no_dead_entries():
    """A closed marker must not leave its description behind (the appendix table would advertise work that is done)."""
    live = set()
    for text in _load_prose(ROOT).values():
        live.update(re.findall(r"<!--\s*PENDING:([a-z0-9][a-z0-9-]*)\s*-->", text))
    assert live, "expected the three known open items to still be marked"
    assert set(_PENDING_NOTES) == live, f"thừa: {set(_PENDING_NOTES) - live}; thiếu: {live - set(_PENDING_NOTES)}"


def test_evidence_rule_count_is_pinned():
    """The report prints how many rules `evidence/extract_evidence.py` lists in its own docstring.

    That number is published in the thesis, so a docstring edit must not change it silently: this test
    fails first, and whoever adds a rule updates the extractor — and the rules it really enforces — on purpose.
    """
    from lab.reporting.thesis import _evidence_rules

    assert _evidence_rules(ROOT) == "8"
