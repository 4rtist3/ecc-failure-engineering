"""V05 — 40–60p thesis skeleton: real evidence tables + author-prose markers, no secrets."""

import json
import re
from pathlib import Path

import pytest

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
    # The whole status table is compared against the dossier summary, located by its header instead of
    # searched for cell by cell: the loose `or "reproduced | 2"` variant the tenth wave found was satisfied by
    # the appendix prose, and a cell that also appears in another table would satisfy a search (11-A NIT-4).
    counts = json.loads((ROOT / "data" / "public-corpus" / "D7" / "summary.json").read_text())["counts"]
    assert sum(counts.values()) == n_cve
    header = "| trạng thái | số CVE |"
    assert header in md, "the CVE status table is gone"
    lines = md.splitlines()
    start = lines.index(header)
    assert lines[start + 2:start + 2 + len(counts)] == [f"| {status} | {n} |" for status, n in sorted(counts.items())], \
        "the status rows do not match summary.json"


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


#: §10.7 rows whose source name is prose rather than an identifier: the token each claim is about.
#: Row [18] names the Minerva line as "CVE-2019-14318, CVE-2019-13628/13629"; the body cites it as
#: "Minerva (CVE-2019-14318 và các advisory liên quan)", so 13628/13629 is deliberately not a token.
_PROSE_ROW_TOKENS = {
    "[16]": ("Antipa",),
    "[17]": ("Brumley", "Tuveri"),
    "[18]": ("Minerva", "CVE-2019-14318"),
    "[19]": ("OpenSSL", "pyca", "libsecp256k1", "libsodium"),
}
_ROW_IDENTIFIERS = re.compile(r"CVE-\d{4}-\d+|(?:RFC|FIPS|SP)\s?\d[\dA-Za-z.-]*")
_HEADING = re.compile(r"^(#{1,3}) (.+)$", re.M)
_SECTION_NO = re.compile(r"^(\d+(?:\.\d+)*)\s")
_CLAIM_NO = re.compile(r"\d+(?:\.\d+)*")


def _reference_rows(md: str) -> tuple[list[list[str]], str]:
    """The §10.7 table rows, and the report without that section."""
    head = "### 10.7 Tài liệu tham khảo"
    start = md.index(head)
    tail = md[start + len(head):]
    nxt = re.search(r"^#{1,3} ", tail, re.M)
    end = start + len(head) + (nxt.start() if nxt else len(tail))
    rows = [[c.strip() for c in line.strip().strip("|").split("|")]
            for line in md[start:end].splitlines() if line.startswith("| [")]
    return rows, md[:start] + md[end:]


def _chunks(md: str) -> list[tuple[int, str | None, str]]:
    """`(chapter, section, text)` for every heading-delimited chunk of the report.

    Chapters are the `##` headings in document order (1 = "Mở đầu" … 10 = the appendix), so a bare number
    in the §10.7 usage column means "that chapter" and `N.M` means that numbered subsection. A heading
    with no leading number (the chapter titles, "So sánh với mốc công bố", …) belongs to its chapter.
    """
    heads = list(_HEADING.finditer(md))
    out: list[tuple[int, str | None, str]] = []
    chapter = 0
    for i, h in enumerate(heads):
        if h.group(1) == "##":
            chapter += 1
        end = heads[i + 1].start() if i + 1 < len(heads) else len(md)
        number = _SECTION_NO.match(h.group(2))
        out.append((chapter, number.group(1) if number else None, md[h.start():end]))
    return out


def _text_for(chunks: list[tuple[int, str | None, str]], number: str) -> str:
    """The text a §10.7 usage number points at: one numbered subsection, or a whole chapter."""
    if "." in number:
        return "".join(text for _, section, text in chunks if section == number)
    return "".join(text for chapter, _, text in chunks if chapter == int(number))


def test_reference_table_usage_claims_match_the_report():
    """§10.7 states where each of the Revised spec's 19 sources is used, so that column is a claim about
    this report and is checked here rather than trusted.

    Two invariants, both read off the regenerated report: a source the row marks "không dùng" must not
    appear anywhere outside §10.7, and a source the row says is used must appear in at least one of the
    sections that row names (a bare number = that chapter). A claim that names no section at all falls
    back to "appears in the body".

    What this does not check is that the token appears in *every* section the row names, nor that a
    mention sits in the right place inside a section — the ninth review wave verified the 19 rows
    section by section by hand.
    """
    md = build_thesis(ROOT)
    rows, body = _reference_rows(md)
    chunks = _chunks(md)
    assert len(rows) == 19, "the Revised spec §19 lists 19 sources"
    for i, (num, source, url, usage) in enumerate(rows, start=1):
        assert num == f"[{i}]" and url, num
        tokens = list(_PROSE_ROW_TOKENS.get(num) or _ROW_IDENTIFIERS.findall(source))
        claims = [c.strip() for c in usage.split("·")]
        if len(claims) == 1:  # one verdict for the whole row
            verdicts = {token: claims[0] for token in tokens}
        else:  # row [19] names four libraries and gives each its own verdict
            verdicts = {}
            for token in tokens:
                claim = next((c for c in claims if token in c), "")
                assert claim, f"{num}: no claim mentions {token}"
                verdicts[token] = claim
        for token, claim in verdicts.items():
            if "không dùng" in claim:
                assert token not in body, f"{num} {token}: marked unused but present in the body"
                continue
            numbers = _CLAIM_NO.findall(claim)
            if not numbers:
                assert token in body, f"{num} {token}: marked used but absent from the body"
                continue
            for number in numbers:
                text = _text_for(chunks, number)
                assert text, f"{num} {token}: '{claim}' names a section the report does not have"
            assert any(token in _text_for(chunks, n) for n in numbers), f"{num} {token}: '{claim}'"


def test_lattice_verdict_is_type_checked_and_null_renders_a_dash(tmp_path):
    """Cột "Kết quả" của bảng lattice (§4.2) chỉ in "thu hồi" cho bool `True`; null in `—`, và một hàng có
    kiểu sai bị bỏ qua thay vì in một kết quả bịa ra — đợt rà soát thứ chín đo được cả hai lỗi."""
    from lab.reporting.thesis import _cell, _fixed_or_dash, _lattice_profile_table, _lattice_verdict

    assert _lattice_verdict(True) == "thu hồi"
    assert _lattice_verdict(False) == "**không** thu hồi"
    assert _lattice_verdict(None) == "—"
    for bad in ("false", "true", 0, 1, [], {}):
        with pytest.raises(TypeError):
            _lattice_verdict(bad)
    # the two null-rendering helpers of the same table, which no test referenced before this wave
    assert _fixed_or_dash(None, 4) == "—" and _cell(None) == "—"
    assert _cell(50) == "50" and _fixed_or_dash(0.3048, 4) == "0,3048"

    row = {"curve": "toy16", "model": "msb_zero", "leak_params": {"zero_msb_bits": 8}, "n_signatures": 48,
           "leaked_bits": 8, "lattice_dim": 50, "seconds": 0.3048, "lll_delta": 0.99,
           "root_hermite_factor": 0.952374, "key_row_log2_norm": 505.094, "key_row_root_hermite": 0.980426,
           "recovered": True}

    def table(rows):
        root = tmp_path / f"r{len(list(tmp_path.iterdir()))}"
        (root / "evidence" / "track-e" / "20260101T000000Z").mkdir(parents=True)
        (root / "evidence" / "track-e" / "20260101T000000Z" / "lattice_profile.json").write_text(
            json.dumps({"rows": rows}))
        return _lattice_profile_table(root)

    good = table([row])
    assert "| toy16 |" in good and good.rstrip().endswith("thu hồi |")
    assert table([dict(row, recovered=None, key_row_log2_norm=None)]).rstrip().endswith("| — |")
    for bad in (dict(row, recovered="false"), dict(row, n_signatures=True), dict(row, seconds="0,3")):
        assert "chưa có" in table([bad]), bad


def test_p256_crt_table_rejects_a_malformed_or_unredacted_summary(tmp_path):
    """Bảng §4.1.4 chỉ in một bản tóm tắt đủ khoá, đúng kiểu và đã biên tập `d`; thiếu thì rơi về thông báo.

    Trước đợt này bảng này không kiểm khoá nào: một artifact hỏng ném `KeyError` ra khỏi `build_thesis()`, và
    một bản tóm tắt còn giữ `d` (thứ `extract_evidence.py` cố ý bỏ) sẽ in residue đó thẳng vào báo cáo.
    """
    from lab.reporting.thesis import _p256_crt_table

    def table(receivers, orders=(2, 3, 5)):
        root = tmp_path / f"r{len(list(tmp_path.iterdir()))}"
        (root / "evidence" / "track-d" / "20260101T000000Z").mkdir(parents=True)
        (root / "evidence" / "track-d" / "20260101T000000Z" / "p256_crt_summary.json").write_text(
            json.dumps({"attack_orders": list(orders), "receivers": receivers}))
        return _p256_crt_table(root)

    def receiver(**over):
        base = {"oracle_queries": 680, "key_bits": 256, "residues_recovered": 19, "ambiguous": [],
                "rejected": [], "modulus_covered": "20994620263333847806005330", "modulus_covered_bits": 84.118,
                "d": None}
        base.update(over)
        return base

    names = ("vulnerable_full_point", "vulnerable_x_only", "fixed")
    good = {name: receiver() for name in names}
    text = table(good)
    assert "| `vulnerable_full_point`" in text and "| `null` |" in text
    assert "680 truy vấn oracle cho mỗi receiver" in text and "| 19/3 |" in text
    # a summary that still carries the residue the extractor drops is never printed
    assert "chưa có" in table({**good, "fixed": receiver(d="12345")})
    # a missing key, a wrong type and a null number fall back instead of raising
    assert "chưa có" in table({**good, "fixed": {k: v for k, v in receiver().items() if k != "rejected"}})
    for bad in (receiver(modulus_covered_bits=None), receiver(ambiguous="none"), receiver(key_bits=True),
                receiver(modulus_covered=2), receiver(residues_recovered="19"), receiver(oracle_queries="680")):
        assert "chưa có" in table({**good, "fixed": bad}), bad
    # one receiver missing, and an empty order list, are both refused
    assert "chưa có" in table({name: good[name] for name in names[:2]})
    assert "chưa có" in table(good, orders=[])
