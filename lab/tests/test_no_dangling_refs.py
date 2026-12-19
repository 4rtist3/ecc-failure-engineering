"""Task 17 guard — no file in the tree may point at a path that was deleted, revive the old `vulnerable`
profile, or name a verification log / a date-stamped artifact that does not exist.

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

The blind spots are listed in §8.14 of docs/report/independent-review.md.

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

DELETED_PATHS = [
    r"docs/plans/",
    r"security-architecture\.(?:pdf|docx)",
    r"lab[./]spikes",
    r"Proposal_Master_Topic14_ECC\.docx",
    r"experiments/Q\d-[A-Za-z0-9-]+\.md",
    r"\bQ\d-(?:chain|backend|dapp|corpus|track-[ef]|tracks-d-g|cve|handoff)\.md",
]
# `vulnerable` used as a PROFILE name (flag, env var, yaml file, profile list).
OLD_PROFILE = [
    r"PROFILE=vulnerable",
    r"--profile[ =]vulnerable",
    r"vulnerable\.yaml",
    r"\bprofiles?\s+[`'\"]?vulnerable\b",
    r"standard\s*[,/]\s*vulnerable\s*[,/]\s*fixed",
    r"standard\s*[,/]\s*vulnerable\b",
    r"\{standard,\s*vulnerable",
    r"standard\s+/\s+vulnerable",
]
# A path under docs/report/verification/ named by any text file must exist: the 18/12 review wave found the
# report pointing at a log that had never been committed, and nothing else caught it.
VERIFICATION_REF = re.compile(r"docs/report/verification/([A-Za-z0-9._-]+\.(?:txt|log|json|md))")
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


def _pruned(dirs, dirpath):
    """The sub-directories a walk may descend into at this level."""
    rel = Path(dirpath).relative_to(REPO_ROOT).as_posix()
    prefix = "" if rel == "." else rel + "/"
    return [d for d in dirs if d not in SKIP_DIRS and f"{prefix}{d}/" not in GENERATED_PATHS]


def _tracked_text_files():
    """Every UTF-8 text file on disk under 2 MB that the guard may read — tracked or not.

    Blind spots, on purpose (they are listed in §8.14 of docs/report/independent-review.md): the four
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
    `_missing_dated_artifacts`.
    """
    files = _tracked_text_files() if files is None else files
    missing = set()
    for rel, text in files:
        for i, line in enumerate(text.splitlines(), 1):
            for name in VERIFICATION_REF.findall(line):
                if not (REPO_ROOT / "docs" / "report" / "verification" / name).is_file():
                    missing.add(f"{rel}:{i}: {name}")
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
    # Two files per probe, a violation in each, one of them under `docs/`, and the violation on line 5: an
    # edit that scans only the first file, only files outside `docs/`, or only the first three lines has to
    # show up here (the ninth wave measured all three shapes against the eighth wave's one-file probes).
    two = [("docs/a.md", "1\n2\n3\n4\nxem `aa-2026-12-19.txt`"),
           ("lab/b.py", "1\n2\n3\n4\nxem `bb-2026-12-19.txt`")]
    assert _missing_dated_artifacts(two, set()) == ["docs/a.md:5: aa-2026-12-19.txt",
                                                    "lab/b.py:5: bb-2026-12-19.txt"]
    assert _missing_dated_artifacts(two, {"aa-2026-12-19.txt"}) == ["lab/b.py:5: bb-2026-12-19.txt"]
    two = [("docs/a.md", "1\n2\n3\n4\nxem docs/report/verification/aa-nope.txt"),
           ("lab/b.py", "1\n2\n3\n4\nxem docs/report/verification/bb-nope.txt")]
    assert _missing_verification_refs(two) == ["docs/a.md:5: aa-nope.txt", "lab/b.py:5: bb-nope.txt"]
    two = [("docs/a.md", "1\n2\n3\n4\nxem docs/plans/old.md"),
           ("lab/b.py", "1\n2\n3\n4\nxem docs/plans/old.md")]
    assert _hits(DELETED_PATHS, two) == ["docs/a.md:5: xem docs/plans/old.md",
                                         "lab/b.py:5: xem docs/plans/old.md"]
    # … the name families a rule could be narrowed to (`final-*` verification logs, `.log` artifacts):
    assert _missing_verification_refs([("p.md", "xem docs/report/verification/final-zz.txt")]) == [
        "p.md:1: final-zz.txt"]
    assert _missing_dated_artifacts([("p.md", "xem `zz-2026-12-19.log`")], set()) == [
        "p.md:1: zz-2026-12-19.log"]
    assert _missing_dated_names("xem `final-measurement-2026-12-19.txt`", known) == []
    # … including the wiring: the no-argument calls must read the module's own walks.
    wiring = [("docs/a.md", "xem docs/plans/old.md\nxem docs/report/verification/aa-nope.txt\n"
                            "xem `aa-2026-12-19.txt`"),
              ("lab/b.py", "xem docs/plans/old.md\nxem docs/report/verification/bb-nope.txt\n"
                           "xem `bb-2026-12-19.txt`")]
    monkeypatch.setattr(sys.modules[__name__], "_tracked_text_files", lambda: wiring)
    monkeypatch.setattr(sys.modules[__name__], "_existing_names", lambda: set())
    assert _missing_dated_artifacts() == ["docs/a.md:3: aa-2026-12-19.txt", "lab/b.py:3: bb-2026-12-19.txt"]
    assert _missing_verification_refs() == ["docs/a.md:2: aa-nope.txt", "lab/b.py:2: bb-nope.txt"]
    assert _hits(DELETED_PATHS) == ["docs/a.md:1: xem docs/plans/old.md", "lab/b.py:1: xem docs/plans/old.md"]


def test_no_old_vulnerable_profile_vocabulary():
    hits = _hits(OLD_PROFILE)
    assert not hits, "docs/code still describe a `vulnerable` profile:\n" + "\n".join(hits)
    # Two files, two hits each, one of them under `docs/` and the second hit past the first three lines: a
    # rule that stops after the first hit, scans only the first file, or skips `docs/` has to show up here.
    two = [("docs/p.md", "PROFILE=vulnerable\n1\n2\n3\n--profile vulnerable"),
           ("lab/q.py", "PROFILE=vulnerable\n1\n2\n3\n--profile vulnerable")]
    assert _hits(OLD_PROFILE, two) == ["docs/p.md:1: PROFILE=vulnerable",
                                       "docs/p.md:5: --profile vulnerable",
                                       "lab/q.py:1: PROFILE=vulnerable",
                                       "lab/q.py:5: --profile vulnerable"]


def test_deleted_files_stay_deleted():
    for rel in ("docs/plans", "lab/spikes", "docs/report/security-architecture.pdf",
                "docs/report/security-architecture.docx", "docs/spec/Proposal_Master_Topic14_ECC.docx"):
        assert not (REPO_ROOT / rel).exists(), rel
    assert not list((REPO_ROOT / "docs" / "experiments").glob("Q[0-9]-*.md"))
    assert (REPO_ROOT / "docs" / "experiments" / "acceptance.md").is_file()
    assert (REPO_ROOT / "docs" / "report" / "security-architecture.md").is_file()
