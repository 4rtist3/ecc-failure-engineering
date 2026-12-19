"""Task 17 guard — no file in the tree may point at a path that was deleted, revive the old `vulnerable`
profile, name a verification log / a date-stamped artifact that does not exist, or cite a section of a
verification log that the log does not have.

Deleted on purpose: docs/plans/ (superseded by docs/superpowers/plans), lab/spikes (promoted to lab/track_e/hnp.py),
the binary security-architecture.docx/.pdf (regenerate with scripts/docs/export_security_doc.py), the
byte-identical Proposal_Master_Topic14_ECC.docx, and the per-gate docs/experiments/Q*.md (now acceptance.md).
The profile set is standard / fixed / D_missing_validation / E_nonce_bias / F_vulnerable_build / G_weak_policy;
a profile literally named `vulnerable` no longer exists. (The words vulnerable/fixed are still fine for CVE
versions, e.g. "vulnerable 3.0.15 vs patched 3.0.16".)

Two walks answer two different questions over the same *pruned* part of the tree — `_pruned` is the one
filter both share:
  * what is READ — every UTF-8 text file on disk under 2 MB, tracked or not (the mutation probes recorded in
    `docs/report/verification/final-tree-guard-2026-12-19.txt` rely on untracked files being read), minus the
    EXEMPT_PREFIXES, any path containing `pnpm-lock`, the SKIP_DIRS and the GENERATED_PATHS;
  * what EXISTS — the basename of every file in that pruned part of the tree, whatever its size, encoding or
    prefix, so a reference to an artifact that really is on disk (under `data/`, `apps/dapp/src/lib/`, or in a
    file the READ walk skips) is never reported as dangling, while a name that exists only under `runs/`
    (gitignored) or a build directory still counts as missing.
The two walks differ on purpose: READ additionally skips the four EXEMPT_PREFIXES, `pnpm-lock` paths, files
over 2 MB and non-UTF-8 files; EXISTS skips none of those, because a name that is on disk does exist.

The blind spots are listed in §8.14 of docs/report/independent-review.md, and the six written shapes the
log-section rule does not see are added in §8.19 of the same file.

What is pinned, and why by value: the filters (`EXEMPT_PREFIXES`, `NON_REPO_DIRS`, `GENERATED_DIRS`,
`GENERATED_PATHS`), the coverage of the read walk (`REQUIRED_READ_PATHS`, one file per subtree), and every
rule on synthetic input with two files per probe. The ninth review wave measured that a one-line edit which
exempts `lab/`, `services/`, `packages/` or `docs/report/verification/` — or scans only the first file, only
files outside `docs/`, or only the first three lines — silenced a rule while the suite stayed green, because
the eighth wave's pins were a size threshold and one-file probes.
"""

import re
from pathlib import Path
import os
import sys

from lab.common.environment import REPO_ROOT

# Files that legitimately NAME the forbidden strings: this guard and the tests that assert their absence,
# plus the design/plan history.
EXEMPT_PREFIXES = ("docs/superpowers/", ".superpowers/", "lab/tests/", "services/backend/test/")

# Every alternative below has a synthetic violation of its own in `test_no_dangling_doc_references`, and the
# mutation harness removes them one at a time: an alternative no pin exercises is an alternative that can
# disappear silently. Case is irrelevant on purpose (a reference is a reference) and the flag is scoped
# (`(?i:…)`, never a global `(?i)`), because `_hits()` joins the list into one expression. No alternative is
# subsumed by another, so removing any single one of them really does lose a shape.
# `security-architecture.md` is deliberately absent: the Markdown source exists and is named in 25 places.
DELETED_PATHS = [
    r"(?i:\bdocs/plans\b(?!-))",                  # the superseded plan directory, with or without its slash
    r"(?i:security-architecture\.(?:pdf|docx))",  # the binary export, never the .md source it is built from
    r"(?i:lab[./]spikes)",                        # the spike module, named as a path or as a dotted import
    r"(?i:Proposal_Master_Topic14_ECC\.docx)",    # the byte-identical proposal copy
    r"(?i:\bQ\d-[A-Za-z0-9-]+\.md)",              # the per-gate files, whatever suffix they carry
]
# `vulnerable` used as a PROFILE name: an assignment, a yaml file, a bare word, the reversed word order, a
# profile list. The flag form (`--profile vulnerable`), the brace form (`{standard, vulnerable}`) and the
# slash form (`standard / vulnerable`) are all matched by the alternatives below, so they are not listed twice.
# The reversed word order is deliberately NOT matched when the word is quoted (the shape the twelfth review
# wave measured): the closed tree-guard log quotes this module's own assertion message, which contains that
# very string, so the branch would turn the committed tree red and the log is a closed record. It is listed
# with the other blind spots in §8.19 of docs/report/independent-review.md.
OLD_PROFILE = [
    r"(?i:\bprofile\s*[:=]\s*[`'\"]?vulnerable\b)",
    r"(?i:vulnerable\.yaml)",
    r"(?i:\bprofiles?\s+[`'\"]?vulnerable\b)",
    r"(?i:\bvulnerable\s+profile\b)",
    r"(?i:\bstandard\s*[,/]\s*vulnerable\b)",
]
# A path under docs/report/verification/ named by any text file must exist: the 18/12 review wave found the
# report pointing at a log that had never been committed, and nothing else caught it. The eleventh wave
# found the same defect one level down — evidence committed later, in dated sub-directories, that no rule
# could see — so the path may carry sub-directories, and a `..` component is always a violation. The twelfth
# wave closed the remaining shapes: `.jsonl` evidence, a name that carries further suffixes
# (`…-2026-12-19.txt.bak`), and a reference that is only a prefix of a longer path — the lookahead makes the
# regex take the whole name instead of stopping at the first extension it knows.
VERIFICATION_REF = re.compile(
    r"docs/report/verification/([A-Za-z0-9._/-]+\.(?:txt|log|json|jsonl|md|html)(?:\.[A-Za-z0-9]+)*)"
    r"(?![A-Za-z0-9._/-])")
# A section of a verification log named by a text file must exist in it: the eleventh wave found twelve
# places claiming "mục 9 của …final-tree-guard-2026-12-19.txt" while the file ended at §8. The docs write
# the reference three ways — the log's path in backticks (sometimes on the next line, behind a blockquote
# marker), the nickname only that log has ("tệp log canh"), and a nickname that means "the log named above"
# ("tệp log ấy", "cùng tệp") — and a reference to a section the closing commit has yet to append is only
# allowed on a line that says so (`CLOSING_COMMIT_MARK`). A sub-section ("mục 8.5") is a section too.
# The same claim is also written `§9`, with a closing quote or bracket right after the number
# (“mục 9” của …), with an opening quote before the log (của “tệp log canh”) and with another preposition
# (mục 9 trong / trên / tại / ở …); every one of those is the same reference, so every one is seen. A blank
# line still ends the sentence: the gaps allow one line break, never two.
TREE_GUARD_LOG = "docs/report/verification/final-tree-guard-2026-12-19.txt"
_GAP = r"[ \t]*(?:\n[ \t]*)?"  # one optional line break, never a blank line
_CLOSER = r"[”\"'’)\]]?"  # a closing quote or bracket the prose may put right after the number
_OPENER = r"[“\"'‘(\[]?"  # an opening quote or bracket the prose may put before the log
_PREP = r"(?:của|trong|trên|tại|ở)"  # the prepositions the docs write the reference with
_PREFIX = r"(?:mục[ \t]+§?[ \t]*|§[ \t]*)"  # "mục 9", "mục §9" and "§9" all name a section
_LOG_PATH = r"docs/report/verification/[A-Za-z0-9._/-]+\.(?:txt|log|md)(?:\.[A-Za-z0-9]+)*(?![A-Za-z0-9._/-])"
LOG_SECTION_REF = re.compile(
    rf"{_PREFIX}(?P<number>\d+(?:\.\d+)*){_CLOSER}{_GAP}{_PREP}[ \t]*{_OPENER}{_GAP}"
    rf"(?:`?(?P<path>{_LOG_PATH})`?|(?P<nick>tệp{_GAP}log{_GAP}canh|tệp{_GAP}log ấy|cùng{_GAP}tệp))"
)
ANY_LOG_PATH = re.compile(_LOG_PATH)
CLOSING_COMMIT_MARK = "do commit đóng đợt thêm vào"
# The same defect in its bare-filename shape: a date-stamped artifact name written without its directory
# (`final-tree-guard-2026-12-19.txt`) must exist somewhere in the tree.
#
# The exact shape, so that a reader knows what is and is not a reference: at least one `[A-Za-z0-9]` before
# the date (a glob such as `*-2026-12-19.txt` therefore is not one), the date written `-YYYY-MM-DD`, and a
# lower-case extension out of `txt|log|json|md`. The date itself is not validated (`zz-2026-13-45.txt` is
# still a reference) and a URL path ending in such a name counts as one. Deliberately not seen: a bare date
# (`2026-12-19.txt`), an underscore before the date (`run_2026-12-19.txt`), another extension (`.csv`,
# `.jsonl`, `.png`) and an upper-case one (`.TXT`).
DATED_ARTIFACT = re.compile(
    r"([A-Za-z0-9][A-Za-z0-9._-]*-20\d{2}-\d{2}-\d{2}\.(?:txt|log|json|md))(?![A-Za-z0-9._-])"
)

# Not repository content at all: never read, and a name that exists only here does not count as existing.
NON_REPO_DIRS = {".git", "node_modules"}
# Generated or vendored output: not read, and a name that exists only here does not count as existing either.
GENERATED_DIRS = {"runtime", ".venv", "__pycache__", "out", "cache", "dist", "build", "broadcast",
                  ".pytest_cache", ".ruff_cache"}
# The same, by path rather than by name: a bare `lib` would also hide the hand-written
# `apps/dapp/src/lib/*.ts`, and `data` is the committed public corpus — neither is skipped any more.
GENERATED_PATHS = {"contracts/lib/", "runs/"}
# Everything the walks prune by name (the docs and the review history use this one name).
SKIP_DIRS = NON_REPO_DIRS | GENERATED_DIRS

#: One representative file per subtree the read walk must cover. A walk that silently stops yielding —
#: the E7 hole the eighth wave half-closed — leaves every rule dead with a green suite, and a size
#: threshold alone does not notice: exempting the largest subtree still leaves hundreds of files. So the
#: coverage is pinned by path, here, and asserted by the first test.
REQUIRED_READ_PATHS = (
    "docs/report/report.md",
    "docs/report/prose/02-co-so-ly-thuyet.md",
    "docs/report/verification/final-tree-guard-2026-12-19.txt",
    "docs/experiments/data/baseline-a-20261202T032300Z.csv",
    "data/public-corpus/D6/openssl-cve-2024-13176-timing.json",
    "apps/dapp/src/lib/amount.ts",
    "scripts/lib/process.sh",
    "lab/cve/catalog.py",
    "packages/schemas/cve/cve-dossier.schema.json",
    "services/backend/package.json",
    "evidence/index.json",
)


#: One synthetic file per directory the mutation harness plants its probes in (`pdir`), so that a rule which
#: starts skipping one of those subtrees turns a pin red instead of silencing the guard.
_PIN_DIRS = ("docs", "docs/report", "docs/report/prose", "docs/report/verification", "lab", "scripts",
             "data", "evidence", "apps", "packages", "services")


def _probe(violations):
    """One synthetic file per pinned directory, `violations` starting on line 5."""
    return [(f"{d}/zz-pin.md", "1\n2\n3\n4\n" + "\n".join(violations)) for d in _PIN_DIRS]


def _expect(payloads, skip=(), ordered=False):
    """Every `rel:line: payload` a rule has to report for `_probe(violations)`.

    `skip` names the violation lines a rule must NOT report (a name that exists, a section that is there);
    `ordered` is for the one rule that returns its hits in file order rather than sorted.
    """
    out = [f"{d}/zz-pin.md:{5 + i}: {p}"
           for d in _PIN_DIRS for i, p in enumerate(payloads) if i not in skip]
    return out if ordered else sorted(out)


def _pruned(dirs, dirpath):
    """The sub-directories a walk may descend into at this level."""
    rel = Path(dirpath).relative_to(REPO_ROOT).as_posix()
    prefix = "" if rel == "." else rel + "/"
    return [d for d in dirs if d not in SKIP_DIRS and f"{prefix}{d}/" not in GENERATED_PATHS]


def _tracked_text_files():
    """Every UTF-8 text file on disk under 2 MB that the guard may read — tracked or not.

    Blind spots, on purpose (they are listed in §8.14 of docs/report/independent-review.md, and the six
    written shapes the log-section rule does not see in §8.19 of the same file): the four
    EXEMPT_PREFIXES, any path containing `pnpm-lock`, the SKIP_DIRS and GENERATED_PATHS above, files over
    2 MB and anything that is not UTF-8 text.
    """
    for dirpath, dirs, files in os.walk(REPO_ROOT):
        dirs[:] = _pruned(dirs, dirpath)
        for name in files:
            path = Path(dirpath) / name
            rel = path.relative_to(REPO_ROOT).as_posix()
            if rel.startswith(EXEMPT_PREFIXES) or "pnpm-lock" in rel or path.stat().st_size > 2_000_000:
                continue
            try:
                yield rel, path.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue  # binary (png/docx/pdf)


def _hits(patterns, files=None):
    """Every line of a read file that matches one of `patterns`, as `rel:line: line`.

    `files` defaults to the whole tree and exists so the rule can be pinned on synthetic input: a test that
    only checked the regexes would not notice if this function stopped reporting anything.
    """
    rx = re.compile("|".join(patterns))
    files = _tracked_text_files() if files is None else files
    found = []
    for rel, text in files:
        for i, line in enumerate(text.splitlines(), 1):
            if rx.search(line):
                found.append(f"{rel}:{i}: {line.strip()[:120]}")
    return found


def _missing_verification_refs(files=None):
    """Every `docs/report/verification/<file>` a text file names must exist on disk.

    `files` defaults to the whole tree and exists so the rule can be pinned on synthetic input, exactly like
    `_missing_dated_artifacts`. A name with an empty or a `..` component is reported whatever exists above the
    directory: a reference may name a file inside `docs/report/verification/`, never climb out of it
    (`../README.md`) and never restart at the filesystem root (`//nvd-2026-12-19/CVE-2015-7940.json`, which
    `Path` would otherwise join as an absolute path).
    """
    files = _tracked_text_files() if files is None else files
    missing = set()
    for rel, text in files:
        for i, line in enumerate(text.splitlines(), 1):
            for name in VERIFICATION_REF.findall(line):
                if "" in name.split("/") or ".." in name.split("/"):
                    missing.add(f"{rel}:{i}: {name}")
                    continue
                if not (REPO_ROOT / "docs" / "report" / "verification" / name).is_file():
                    missing.add(f"{rel}:{i}: {name}")
    return sorted(missing)


def _next_section(body):
    """The number of the one section a closing commit may still append to `body`.

    The highest top-level number the log already carries, plus one. `## 8. Lần chạy` counts as 8 while
    `### 8.1 Bộ canh` and `### 8.9 X` do not — the same rule `_has_section` applies — so a log that ends at
    §8 promises §9 and nothing else.
    """
    found = re.findall(r"^#{2,4} (\d+)(?:[ \t]|$|\.(?!\d))", body, re.M)
    return str(max((int(n) for n in found), default=0) + 1)


def _has_section(body, number):
    """True when `body` carries a `## N.` / `### N.M` heading for `number` — and not merely a longer one.

    `## 8. Lần chạy` satisfies "mục 8" and `### 8.1 Bộ canh` satisfies "mục 8.1", but `### 8.1` never
    satisfies "mục 8": the number has to be followed by the end of the heading, by a dot that is not a
    decimal point, or by white space.
    """
    return re.search(rf"^#{{2,4}} {re.escape(number)}(?:[ \t]|$|\.(?!\d))", body, re.M) is not None


def _missing_log_sections(files=None):
    """Every `mục N của <verification log>` a text file names must exist as a heading in that log.

    The file existing is not enough — the eleventh review wave found the report citing a section the file
    never had. A reference names the log by path, by the nickname only the tree-guard log has, or by a
    nickname that means "the log named above" (resolved to the nearest path named earlier in the same file);
    it may straddle one line break. A section the closing commit has yet to append is allowed only on the
    line that says so, and only when it is the very next section of the tree-guard log — the one log a
    closing commit appends to — so the promise can no longer excuse a section that will never exist or a
    section of another log. A path with a `..` component never is, and a nickname with no path above it is
    reported because it cannot be checked. `files` defaults to the whole tree, as in the rules above.
    """
    files = _tracked_text_files() if files is None else files
    missing = set()
    for rel, text in files:
        lines = [line.lstrip("> \t") for line in text.splitlines()]  # a blockquote marker is not part of the sentence
        flat = "\n".join(lines)
        for m in LOG_SECTION_REF.finditer(flat):
            i = flat.count("\n", 0, m.start())
            number, log, nickname = m.group("number"), m.group("path"), ""
            if log is None:
                nickname = re.sub(r"\s+", " ", m.group("nick"))
                if nickname == "tệp log canh":
                    log = TREE_GUARD_LOG
                else:
                    before = list(ANY_LOG_PATH.finditer(flat, 0, m.start()))
                    log = before[-1].group(0) if before else None
            if log is None:
                missing.add(f"{rel}:{i + 1}: mục {number} của {nickname} (chưa nêu đường dẫn tệp log)")
                continue
            if ".." in log.split("/"):
                missing.add(f"{rel}:{i + 1}: mục {number} của {log}")
                continue
            try:
                body = (REPO_ROOT / log).read_text(encoding="utf-8")
            except OSError:
                body = ""
            if _has_section(body, number):
                continue
            if (CLOSING_COMMIT_MARK in lines[i] and log == TREE_GUARD_LOG
                    and number == _next_section(body)):
                continue
            missing.add(f"{rel}:{i + 1}: mục {number} của {log}")
    return sorted(missing)


def _existing_names():
    """Basenames of every file in the pruned part of the tree — what "exists" means here.

    Size, encoding and the READ walk's EXEMPT_PREFIXES / `pnpm-lock` filter do not matter (a 3 MB log or a
    file under `lab/tests/` still exists), but the pruned directories do: a name that lives only under `runs/`
    or a build directory is not in a clean clone, so a reference to it is dangling.
    """
    names = set()
    for dirpath, dirs, files in os.walk(REPO_ROOT):
        dirs[:] = _pruned(dirs, dirpath)
        names.update(files)
    return names


def _missing_dated_names(text, known):
    """Date-stamped artifact names in `text` that exist nowhere in the tree."""
    return sorted({name for name in DATED_ARTIFACT.findall(text) if name not in known})


def _missing_dated_artifacts(files=None, known=None):
    """Every date-stamped artifact name a text file mentions must exist somewhere in the tree.

    `files` / `known` default to the whole tree and exist so the rule can be pinned on synthetic input: a
    test that only checked the regex would not notice if this function stopped reporting anything.
    """
    files = _tracked_text_files() if files is None else files
    known = _existing_names() if known is None else known
    missing = set()
    for rel, text in files:
        for i, line in enumerate(text.splitlines(), 1):
            missing.update(f"{rel}:{i}: {name}" for name in _missing_dated_names(line, known))
    return sorted(missing)


def test_no_dangling_doc_references(monkeypatch):
    # The filters ARE the guard: pin them by value, so that a one-line edit which exempts or prunes a
    # subtree (the E7 hole the eighth wave half-closed) turns this red instead of silencing four rules.
    assert EXEMPT_PREFIXES == ("docs/superpowers/", ".superpowers/", "lab/tests/", "services/backend/test/")
    assert NON_REPO_DIRS == {".git", "node_modules"}
    assert GENERATED_DIRS == {"runtime", ".venv", "__pycache__", "out", "cache", "dist", "build", "broadcast",
                              ".pytest_cache", ".ruff_cache"}
    assert GENERATED_PATHS == {"contracts/lib/", "runs/"}
    assert SKIP_DIRS == NON_REPO_DIRS | GENERATED_DIRS

    # One walk feeds all three rules, and the walk itself is pinned: the eighth review wave showed that a
    # guard whose walk silently stops yielding (an `or True` in the skip condition, an EXEMPT_PREFIX that
    # swallows `docs/report/`) leaves every rule dead with a green suite.
    files = list(_tracked_text_files())
    known = _existing_names()
    read = {rel for rel, _ in files}
    assert len(read) > 400, f"the walk yields only {len(read)} files"
    for rel in REQUIRED_READ_PATHS:
        assert rel in read, f"the walk no longer reads {rel}"
    for top in ("apps", "data", "docs", "evidence", "lab", "packages", "scripts", "services"):
        assert any(rel.startswith(f"{top}/") for rel in read), f"the walk reads nothing under {top}/"
    assert not any(rel.startswith(tuple(GENERATED_PATHS)) for rel in read), "a pruned path leaked in"

    hits = _hits(DELETED_PATHS, files)
    assert not hits, "references to deleted paths:\n" + "\n".join(hits)
    missing = _missing_verification_refs(files)
    assert not missing, "references to verification logs that do not exist:\n" + "\n".join(missing)
    dated = _missing_dated_artifacts(files, known)
    assert not dated, "date-stamped artifacts named but absent from the tree:\n" + "\n".join(dated)
    sections = _missing_log_sections(files)
    assert not sections, "references to log sections that do not exist:\n" + "\n".join(sections)

    # A name that exists only under the gitignored `runs/` must not count as existing — the property the
    # module docstring promises. Plant one and require both the name set and the dated rule to ignore it.
    decoy = REPO_ROOT / "runs" / "zz-runsonly-2026-12-19.txt"
    decoy.parent.mkdir(parents=True, exist_ok=True)
    decoy.write_text("decoy\n", encoding="utf-8")
    try:
        assert "zz-runsonly-2026-12-19.txt" not in _existing_names(), "runs/ leaked into the name set"
        assert _missing_dated_artifacts([("p.md", "xem `zz-runsonly-2026-12-19.txt`")], _existing_names()) == [
            "p.md:1: zz-runsonly-2026-12-19.txt"]
    finally:
        decoy.unlink()

    # The bare-filename shape is the one VERIFICATION_REF cannot see, so pin it on synthetic lines …
    assert DATED_ARTIFACT.findall("xem `zz-2026-12-19.txt`") == ["zz-2026-12-19.txt"]
    assert DATED_ARTIFACT.findall("xem `docs/report/verification/*-2026-12-19.txt`") == []
    assert DATED_ARTIFACT.findall("xem `zz-2026-12-19.txt.bak`") == []  # the lookahead, not just the shape
    # … and pin every rule on synthetic input: a regex that still matches says nothing about a function that
    # stopped reporting. That is how the seventh review wave silenced the dated-name rule (a `return []` left
    # the suite green) and how the eighth found the same hole one level up, in the walk and in the other two.
    # One file per pinned directory, the violations from line 5 on: an edit that scans only the first file,
    # only files outside `docs/`, only the first three lines, or skips one subtree has to show up here (the
    # ninth wave measured the first three shapes against the eighth wave's one-file probes).
    dated = ["xem `aa-2026-12-19.txt`", "xem `ab-2026-12-19.log`",
             "xem `ac-2026-12-19.json`", "xem `ad-2026-12-19.md`"]
    dated_names = ["aa-2026-12-19.txt", "ab-2026-12-19.log", "ac-2026-12-19.json", "ad-2026-12-19.md"]
    assert _missing_dated_artifacts(_probe(dated), set()) == _expect(dated_names)
    assert _missing_dated_artifacts(_probe(dated), {"aa-2026-12-19.txt"}) == _expect(dated_names, skip=(0,))
    # one reference per extension VERIFICATION_REF accepts (txt, log, json, jsonl, md, html) and the
    # sub-directory shape, so that dropping a single extension turns this red
    verif = ["xem docs/report/verification/aa-nope.txt", "xem docs/report/verification/ab-nope.log",
             "xem docs/report/verification/ac-nope.json", "xem docs/report/verification/ad-nope.jsonl",
             "xem docs/report/verification/ae-nope.md", "xem docs/report/verification/af-nope.html",
             "xem docs/report/verification/zz-sub/ag-nope.txt"]
    verif_names = ["aa-nope.txt", "ab-nope.log", "ac-nope.json", "ad-nope.jsonl", "ae-nope.md",
                   "af-nope.html", "zz-sub/ag-nope.txt"]
    assert _missing_verification_refs(_probe(verif)) == _expect(verif_names)
    # … the sub-directory shape the eleventh wave added, one that resolves, a path that climbs out of
    # the directory (it would resolve to a real file if `..` were followed), one that restarts at the
    # filesystem root (`Path` would join it as an absolute path), and a name that carries a further suffix
    # (which the regex used to report under its first extension alone).
    assert _missing_verification_refs([("p.md", "xem docs/report/verification/zz-sub/zz-nope.txt")]) == [
        "p.md:1: zz-sub/zz-nope.txt"]
    assert _missing_verification_refs([("p.md", "xem docs/report/verification/nvd-2026-12-19/CVE-2015-7940.json")]) == []
    assert _missing_verification_refs([("p.md", "xem docs/report/verification/../README.md")]) == [
        "p.md:1: ../README.md"]
    assert _missing_verification_refs([("p.md", "xem docs/report/verification//nvd-2026-12-19/CVE-2015-7940.json")]) == [
        "p.md:1: /nvd-2026-12-19/CVE-2015-7940.json"]
    assert _missing_verification_refs([("p.md", "xem docs/report/verification/aa-nope.txt.bak")]) == [
        "p.md:1: aa-nope.txt.bak"]
    # … the lookahead: a name that is only the prefix of a longer one is not a reference at all (without it
    # the regex reports `aa-nope.txt` for a line that writes `aa-nope.txtX`), and the refusal of a name that
    # restarts at the filesystem root — pinned with a name that would really resolve, against the mount the
    # tests run under, if the refusal were dropped (`Path` joins an absolute name as an absolute path)
    assert _missing_verification_refs([("p.md", "xem docs/report/verification/aa-nope.txtX")]) == []
    absolute = f"docs/report/verification/{REPO_ROOT}/docs/report/verification/final-tree-guard-2026-12-19.txt"
    assert _missing_verification_refs([("p.md", "xem " + absolute)]) == [
        f"p.md:1: {REPO_ROOT}/docs/report/verification/final-tree-guard-2026-12-19.txt"]
    # … and the section anchor: a file that exists may still lack the section a text cites.
    log = TREE_GUARD_LOG
    assert _missing_log_sections(_probe([f"xem mục 99 của `{log}`", f"xem mục 8 của `{log}`"])) == _expect(
        [f"mục 99 của {log}", f"mục 8 của {log}"], skip=(1,))
    # the nickname only that log has, a reference split across a blockquote line, and the promise the
    # closing commit is allowed to make — the shapes the eleventh wave had to tell apart
    assert _missing_log_sections([("p.md", "xem mục 99 của tệp log canh")]) == [f"p.md:1: mục 99 của {log}"]
    assert _missing_log_sections([("p.md", "xem mục 5 của tệp\n> log canh")]) == []
    assert _missing_log_sections([("p.md", "xem mục 99 của\n> `" + log + "`")]) == [f"p.md:1: mục 99 của {log}"]
    assert _missing_log_sections([("p.md", f"xem mục 99 của `{log}` ({CLOSING_COMMIT_MARK})")]) == [
        f"p.md:1: mục 99 của {log}"]
    # the promise belongs to the line that carries the reference, not to the file around it
    assert _missing_log_sections([("p.md", f"xem mục 99 của `{log}`\n({CLOSING_COMMIT_MARK})")]) == [
        f"p.md:1: mục 99 của {log}"]
    # the promise is narrow: it names the tree-guard log and the one section a closing commit may still
    # append to it — never a section that will never exist, never a section of another log, and never
    # anything at all without the mark on the line that carries the reference
    nxt = _next_section((REPO_ROOT / log).read_text(encoding="utf-8"))
    assert _missing_log_sections([("p.md", f"xem mục {nxt} của `{log}` ({CLOSING_COMMIT_MARK})")]) == []
    assert _missing_log_sections([("p.md", f"xem mục {nxt} của tệp log canh ({CLOSING_COMMIT_MARK})")]) == []
    assert _missing_log_sections([("p.md", f"xem mục {nxt} của `{log}`")]) == [f"p.md:1: mục {nxt} của {log}"]
    assert _missing_log_sections([("p.md", f"xem mục {nxt} của `{log}`\n({CLOSING_COMMIT_MARK})")]) == [
        f"p.md:1: mục {nxt} của {log}"]
    assert _missing_log_sections([("p.md", f"xem mục {int(nxt) + 1} của `{log}` ({CLOSING_COMMIT_MARK})")]) == [
        f"p.md:1: mục {int(nxt) + 1} của {log}"]
    other = "docs/report/verification/final-measurement-2026-12-19.txt"
    assert _missing_log_sections([("p.md", f"xem mục {nxt} của `{other}` ({CLOSING_COMMIT_MARK})")]) == [
        f"p.md:1: mục {nxt} của {other}"]
    # … and the promise aimed at another log's own next section. The line above names the tree-guard log's
    # number, which the other log does not have; this one names the number that log itself promises, so it is
    # the narrowing to the tree-guard log — and nothing else — that keeps it out.
    other_next = _next_section((REPO_ROOT / other).read_text(encoding="utf-8"))
    assert _missing_log_sections([("p.md", f"xem mục {other_next} của `{other}` ({CLOSING_COMMIT_MARK})")]) == [
        f"p.md:1: mục {other_next} của {other}"]
    assert _next_section("## 8. Lần chạy\n### 8.1 Bộ canh\n### 8.9 X\n") == "9" and _next_section("") == "1"
    # the nicknames that mean "the log named above" resolve to the NEAREST path named above them — the
    # first one would silently check the wrong log — and are reported when no path was named above them
    assert _missing_log_sections([("p.md", f"xem `{log}`\nxem mục 8 của cùng tệp")]) == []
    assert _missing_log_sections([("p.md", f"xem `{log}`\nxem mục 99 của tệp log ấy")]) == [
        f"p.md:2: mục 99 của {log}"]
    assert _missing_log_sections([("p.md", f"xem `{other}`\nxem `{log}`\nxem mục 8 của cùng tệp")]) == []
    assert _missing_log_sections([("p.md", f"xem `{log}`\nxem `{other}`\nxem mục 2 của cùng tệp")]) == [
        f"p.md:3: mục 2 của {other}"]
    assert _missing_log_sections([("p.md", "xem mục 8 của cùng tệp")]) == [
        "p.md:1: mục 8 của cùng tệp (chưa nêu đường dẫn tệp log)"]
    # a sub-section is a section, and a longer number never satisfies a shorter one
    assert _missing_log_sections([("p.md", "xem mục 8.5 của tệp log canh")]) == []
    assert _missing_log_sections([("p.md", "xem mục 8.9 của tệp log canh")]) == [f"p.md:1: mục 8.9 của {log}"]
    assert _has_section("## 8. Lần chạy\n", "8") and not _has_section("### 8.1 Bộ canh\n", "8")
    assert _has_section("### 8.1 Bộ canh\n", "8.1") and not _has_section("## 8. Lần chạy\n", "8.1")
    # another log's section is not this rule's business, and a path that climbs out of the directory is
    # reported even when the line carries the promise
    assert _missing_log_sections([("p.md", "xem mục 2 của tệp kiểm chứng")]) == []
    assert _missing_log_sections([("p.md", f"xem mục 9 của `docs/report/verification/../README.md` ({CLOSING_COMMIT_MARK})")]) == [
        "p.md:1: mục 9 của docs/report/verification/../README.md"]
    # the shapes the same sentence takes in prose — a closing quote or bracket right after the number, an
    # opening quote before the log, the § notation, another preposition — and the two that are not a
    # reference to a log at all: another object, and a blank line that ends the sentence
    assert _missing_log_sections([("p.md", f"xem “mục 99” của `{log}`")]) == [f"p.md:1: mục 99 của {log}"]
    assert _missing_log_sections([("p.md", "xem mục 99 của “tệp log canh”")]) == [f"p.md:1: mục 99 của {log}"]
    assert _missing_log_sections([("p.md", f"xem §99 của `{log}`")]) == [f"p.md:1: mục 99 của {log}"]
    assert _missing_log_sections([("p.md", f"xem mục 99 trong `{log}`")]) == [f"p.md:1: mục 99 của {log}"]
    assert _missing_log_sections([("p.md", "xem mục 99 ở tệp log canh")]) == [f"p.md:1: mục 99 của {log}"]
    assert _missing_log_sections([("p.md", "xem mục 99 của báo cáo")]) == []
    assert _missing_log_sections([("p.md", "xem mục 99 của\n\ntệp log canh")]) == []
    # one violation per alternative of DELETED_PATHS and per branch of its two inner groups: removing any
    # single one of them — or scanning only the first file, only files outside `docs/`, or only the first
    # three lines — has to turn this red
    deleted = ["xem docs/plans/old.md", "xem security-architecture.pdf", "xem security-architecture.docx",
               "xem lab/spikes/hnp.py", "xem lab.spikes", "xem Proposal_Master_Topic14_ECC.docx",
               "xem docs/experiments/Q3-chain.md"]
    assert _hits(DELETED_PATHS, _probe(deleted)) == _expect(deleted, ordered=True)
    # … the name families a rule could be narrowed to (`final-*` verification logs, `.log` artifacts):
    assert _missing_verification_refs([("p.md", "xem docs/report/verification/final-zz.txt")]) == [
        "p.md:1: final-zz.txt"]
    assert _missing_dated_artifacts([("p.md", "xem `zz-2026-12-19.log`")], set()) == [
        "p.md:1: zz-2026-12-19.log"]
    assert _missing_dated_names("xem `final-measurement-2026-12-19.txt`", known) == []
    # … including the wiring: the no-argument calls must read the module's own walks.
    wiring = [("docs/a.md", "xem docs/plans/old.md\nxem docs/report/verification/aa-nope.txt\n"
                            "xem `aa-2026-12-19.txt`\nxem mục 99 của tệp log canh"),
              ("lab/b.py", "xem docs/plans/old.md\nxem docs/report/verification/bb-nope.txt\n"
                           "xem `bb-2026-12-19.txt`\nxem mục 99 của tệp log canh")]
    monkeypatch.setattr(sys.modules[__name__], "_tracked_text_files", lambda: wiring)
    monkeypatch.setattr(sys.modules[__name__], "_existing_names", lambda: set())
    assert _missing_dated_artifacts() == ["docs/a.md:3: aa-2026-12-19.txt", "lab/b.py:3: bb-2026-12-19.txt"]
    assert _missing_verification_refs() == ["docs/a.md:2: aa-nope.txt", "lab/b.py:2: bb-nope.txt"]
    assert _missing_log_sections() == [f"docs/a.md:4: mục 99 của {log}", f"lab/b.py:4: mục 99 của {log}"]
    assert _hits(DELETED_PATHS) == ["docs/a.md:1: xem docs/plans/old.md", "lab/b.py:1: xem docs/plans/old.md"]


def test_no_old_vulnerable_profile_vocabulary():
    hits = _hits(OLD_PROFILE)
    assert not hits, "docs/code still describe a `vulnerable` profile:\n" + "\n".join(hits)
    # One violation per alternative of OLD_PROFILE, in every pinned directory, from line 5 on: a rule that
    # drops an alternative, stops after the first hit, scans only the first file, skips `docs/` or any
    # other subtree, or reads only the first three lines has to show up here.
    profile = ["PROFILE=vulnerable", "--profile vulnerable", "deploy/profiles/vulnerable.yaml",
               "the vulnerable profile", "standard,vulnerable"]
    assert _hits(OLD_PROFILE, _probe(profile)) == _expect(profile, ordered=True)


def test_deleted_files_stay_deleted():
    for rel in ("docs/plans", "lab/spikes", "docs/report/security-architecture.pdf",
                "docs/report/security-architecture.docx", "docs/spec/Proposal_Master_Topic14_ECC.docx"):
        assert not (REPO_ROOT / rel).exists(), rel
    assert not list((REPO_ROOT / "docs" / "experiments").glob("Q[0-9]-*.md"))
    assert (REPO_ROOT / "docs" / "experiments" / "acceptance.md").is_file()
    assert (REPO_ROOT / "docs" / "report" / "security-architecture.md").is_file()
