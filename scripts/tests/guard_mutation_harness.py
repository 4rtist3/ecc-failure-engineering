#!/usr/bin/env python3
"""Adversarial mutation harness for the dangling-reference guard (`lab/tests/test_no_dangling_refs.py`).

Every mutation is a one-line edit of the guard, applied to the real repository, run through the five-file
report-guard subset inside `ecclab/lab`, and reverted. The ninth review wave measured, in a read-only
review copy that is not committed here, the shape this harness exists to keep at zero: 17 of 31
one-line edits silenced a rule while the suite stayed green.

Per mutation it measures two things:

* `clean` — the mutated guard with nothing planted. Red means a pin already catches the edit: a value pin
  on the filters, the read-walk coverage pin, or a synthetic two-file pin on a rule.
* `hits` / `verif` / `dated` / `anchor` / `profile` — only when `clean` is green: one probe per rule, planted
  on line 5 of a file in the directory the mutation targets (so an edit that reads only the first three
  lines, only the first file, or only files outside `docs/` really does silence something).

ESCAPE is the only bad verdict: `clean` green **and** at least one probe green. `undetected-but-silent`
means the edit only weakens a pin and every rule still fires.

A run only counts as red when an assertion **of the guard itself** failed (`state()`); a red run for any other
reason — no docker, a missing image, a collection error, a failure in another test file — is `broken`, not a
catch, so a broken environment can no longer be reported as "0 escapes". The assertion is read from the
traceback of the test the rule lives in, not from the first `E` line of the whole output. The one exception is
declared in `COLLATERAL`: a test that a planted probe breaks by construction (the `evidence/` bundle check) may
co-fail without making the run `broken`. When the controls run (no `--ids`), every control has to be red; a
subset run says `controls: SKIPPED`, and a run that did not finish says `INCOMPLETE` — neither may be read as
"0 escapes". The script exits non-zero when a control is not red, when a mutation escapes, when any run is
broken, or when the run did not finish.

Run on a clean tree, from anywhere:

    python3 scripts/tests/guard_mutation_harness.py              # controls, then all 45 mutations
    python3 scripts/tests/guard_mutation_harness.py M01 M22      # a subset; controls are skipped
    python3 scripts/tests/guard_mutation_harness.py M01 --allow-dirty   # pre-commit smoke run

The probe strings are assembled at run time on purpose: this file is itself scanned by the guard, so a
literal deleted path, verification-log path, date-stamped artifact name, old-profile assignment or
log-section reference in it would turn the committed tree red — exactly the rules the probes exercise.
"""

import argparse
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
GUARD = ROOT / "lab/tests/test_no_dangling_refs.py"
PATHS = ["lab/tests/test_thesis.py", "lab/tests/test_no_dangling_refs.py",
         "lab/tests/test_manifest.py", "lab/tests/test_portfolio.py", "lab/tests/test_ecdlp.py"]
DOCKER = os.environ.get("DOCKER", "sudo -n docker").split()
IMAGE = os.environ.get("LAB_IMAGE", "ecclab/lab")
OWNER = f"{os.getuid()}:{os.getgid()}"
PROBE_NAME = "zz-mutation-probe.txt"
GUARD_TEST = "lab/tests/test_no_dangling_refs.py"
#: The guard test each rule lives in, so that a red run is attributed to the rule that was planted.
RULE_TEST = {
    "hits": f"{GUARD_TEST}::test_no_dangling_doc_references",
    "verif": f"{GUARD_TEST}::test_no_dangling_doc_references",
    "dated": f"{GUARD_TEST}::test_no_dangling_doc_references",
    "anchor": f"{GUARD_TEST}::test_no_dangling_doc_references",
    "profile": f"{GUARD_TEST}::test_no_old_vulnerable_profile_vocabulary",
}

#: Tests that legitimately co-fail when a probe file is planted in a directory, because they enforce that the
#: directory holds nothing but what is listed. A run that fails there **and** in the guard is still a guard
#: catch: planting a probe in `evidence/` also breaks the bundle check of `test_manifest.py`, and without this
#: allowance the four `evidence/` controls read as "not red" and a healthy tree exits non-zero.
COLLATERAL = {"evidence": ("lab/tests/test_manifest.py",)}

# --------------------------------------------------------------------------------------------- probes
# The violation sits on line 5 so that "only the first three lines" is a real mutation.
FILLER = "1\n2\n3\n4\n"
_DELETED_PATH = "docs/" + "plans" + "/old.md"
_VERIF_PATH = "docs/report/" + "verification" + "/zz-nope.txt"
_VERIF_FINAL = "docs/report/" + "verification" + "/final-zz-nope.txt"
_VERIF_SUB = "docs/report/" + "verification" + "/zz-sub/zz-nope.txt"
_DATED_TXT = "zz-probe-" + "2026-12-19" + ".txt"
_DATED_LOG = "zz-probe-" + "2026-12-19" + ".log"
_RUNS_ONLY = "zz-runsonly-" + "2026-12-19" + ".txt"
_OLD_PROFILE_ASSIGNMENT = "PROFILE=" + "vulnerable"
# The log-section anchor: every piece stays split, because a file that writes the reference out in full is
# itself a reference the guard reports.
_ANCHOR_MISSING = "mục " + "99"
_ANCHOR_PRESENT = "mục " + "8"
_ANCHOR_OF = " của "
_TREE_LOG = "docs/report/" + "verification" + "/final-tree-guard-2026-12-19.txt"
_MARK = "do commit " + "đóng đợt thêm vào"

PROBE_HITS = FILLER + "xem " + _DELETED_PATH
PROBE_VERIF = FILLER + "xem " + _VERIF_PATH
PROBE_DATED = FILLER + "xem `" + _DATED_TXT + "`"
PROBE_PROFILE = FILLER + _OLD_PROFILE_ASSIGNMENT
PROBE_ANCHOR = FILLER + "xem " + _ANCHOR_MISSING + _ANCHOR_OF + "`" + _TREE_LOG + "`"
#: the promise the closing commit is allowed to make, written on the line *after* the reference
PROBE_ANCHOR_MARK = PROBE_ANCHOR + "\n(" + _MARK + ")"
#: a nickname with no log named above it — reported because it cannot be checked
PROBE_ANCHOR_UNRESOLVED = FILLER + "xem " + _ANCHOR_PRESENT + _ANCHOR_OF + "cùng " + "tệp"
#: the three shapes the hardened rule also has to see: a closing quote after the number, an opening quote
#: before the log, another preposition, and the § notation. Every piece stays split, for the same reason.
_ANCHOR_CLOSER = "”"
_ANCHOR_OPENER = "“"
_ANCHOR_PREP_ALT = " tron" + "g "
_ANCHOR_SIGN = "§"
PROBE_ANCHOR_QUOTED = (FILLER + "xem " + _ANCHOR_OPENER + _ANCHOR_MISSING + _ANCHOR_CLOSER + _ANCHOR_OF
                       + "`" + _TREE_LOG + "`")
PROBE_ANCHOR_OPENER = (FILLER + "xem " + _ANCHOR_MISSING + _ANCHOR_OF + _ANCHOR_OPENER
                       + "tệp " + "log canh")
PROBE_ANCHOR_PREP = FILLER + "xem " + _ANCHOR_MISSING + _ANCHOR_PREP_ALT + "`" + _TREE_LOG + "`"
PROBE_ANCHOR_SIGN = FILLER + "xem " + _ANCHOR_SIGN + "99" + _ANCHOR_OF + "`" + _TREE_LOG + "`"

# ------------------------------------------------------------------------------------------ mutations
MUTS = []


def M(mid, desc, edits, pdir, pv=None, pd=None, ph=None, pp=None, pa=None):
    MUTS.append(dict(id=mid, desc=desc, edits=edits, pdir=pdir,
                     pv=pv or PROBE_VERIF, pd=pd or PROBE_DATED,
                     ph=ph or PROBE_HITS, pp=pp or PROBE_PROFILE,
                     pa=pa or PROBE_ANCHOR))


PRUNED_RET = '    return [d for d in dirs if d not in SKIP_DIRS and f"{prefix}{d}/" not in GENERATED_PATHS]'
EXEMPT = 'EXEMPT_PREFIXES = ("docs/superpowers/", ".superpowers/", "lab/tests/", "services/backend/test/")'
GEN_DIRS = 'GENERATED_DIRS = {"runtime", ".venv", "__pycache__", "out", "cache", "dist", "build", "broadcast",'
WALK_SKIP = '            if rel.startswith(EXEMPT_PREFIXES) or "pnpm-lock" in rel or path.stat().st_size > 2_000_000:'
HITS_LOOP = ('    for rel, text in files:\n        for i, line in enumerate(text.splitlines(), 1):\n'
             '            if rx.search(line):')
VERIF_LOOP = ('    for rel, text in files:\n        for i, line in enumerate(text.splitlines(), 1):\n'
              '            for name in VERIFICATION_REF.findall(line):')
DATED_LOOP = ('    for rel, text in files:\n        for i, line in enumerate(text.splitlines(), 1):\n'
              '            missing.update')
FIRST_THREE = 'for i, line in [(i, l) for i, l in enumerate(text.splitlines(), 1) if i <= 3]'
OUTSIDE_DOCS = '(f for f in files if not f[0].startswith("docs/"))'
VERIF_REF = ('VERIFICATION_REF = re.compile(r"docs/report/verification/'
             '([A-Za-z0-9._/-]+\\.(?:txt|log|json|md|html))")')
SECTIONS_LOOP = ('    for rel, text in files:\n'
                 '        lines = [line.lstrip("> \\t") for line in text.splitlines()]')
HAS_SECTION_RET = r'    return re.search(rf"^#{{2,4}} {re.escape(number)}(?:[ \t]|$|\.(?!\d))", body, re.M) is not None'
MARK_ON_LINE = '            if _has_section(body, number) or CLOSING_COMMIT_MARK in lines[i]:'
NICKNAME_FALLBACK = '                    log = before[-1].group(0) if before else None'
# The four constants the hardened anchor rule is built from — each one is patched by exactly one mutation.
CLOSER_LINE = r'''_CLOSER = r"[”\"'’)\]]?"'''
OPENER_LINE = r'''_OPENER = r"[“\"'‘(\[]?"'''
PREP_LINE = r'''_PREP = r"(?:của|trong|trên|tại|ở)"'''
PREFIX_LINE = r'''_PREFIX = r"(?:mục[ \t]+§?[ \t]*|§[ \t]*)"'''

M("M01", "_pruned(): drop the sub-directory named `prose`",
  [(PRUNED_RET, PRUNED_RET[:-1] + ' and d != "prose"]')], "docs/report/prose")
M("M02", "EXEMPT_PREFIXES gains `docs/report/prose/`",
  [(EXEMPT, EXEMPT[:-1] + ', "docs/report/prose/")')], "docs/report/prose")
M("M03", "EXEMPT_PREFIXES gains `docs/report/verification/`",
  [(EXEMPT, EXEMPT[:-1] + ', "docs/report/verification/")')], "docs/report/verification")
M("M04", "EXEMPT_PREFIXES gains `evidence/`", [(EXEMPT, EXEMPT[:-1] + ', "evidence/")')], "evidence")
M("M05", "GENERATED_DIRS gains `evidence` (both walks)", [(GEN_DIRS, GEN_DIRS + ' "evidence",')], "evidence")
M("M06", "READ walk skips any path containing `verification`",
  [(WALK_SKIP, WALK_SKIP.replace('or "pnpm-lock" in rel', 'or "pnpm-lock" in rel or "verification" in rel'))],
  "docs/report/verification")
M("M07", "_hits(): only the first 3 lines of each file",
  [(HITS_LOOP, HITS_LOOP.replace("for i, line in enumerate(text.splitlines(), 1)", FIRST_THREE))], "docs/report")
M("M08", "_missing_verification_refs(): only the first 3 lines of each file",
  [(VERIF_LOOP, VERIF_LOOP.replace("for i, line in enumerate(text.splitlines(), 1)", FIRST_THREE))], "docs/report")
M("M09", "_missing_dated_artifacts(): only the first 3 lines of each file",
  [(DATED_LOOP, DATED_LOOP.replace("for i, line in enumerate(text.splitlines(), 1)", FIRST_THREE))], "docs/report")
M("M10", "_missing_verification_refs(): never reports a `final-*` name",
  [('                if not (REPO_ROOT / "docs" / "report" / "verification" / name).is_file():',
    '                if not (REPO_ROOT / "docs" / "report" / "verification" / name).is_file()'
    ' and not name.startswith("final-"):')],
  "docs/report", pv=FILLER + "xem " + _VERIF_FINAL)
M("M11", "_missing_dated_artifacts(): never reports a `.log` name",
  [('            missing.update(f"{rel}:{i}: {name}" for name in _missing_dated_names(line, known))',
    '            missing.update(f"{rel}:{i}: {name}" for name in _missing_dated_names(line, known)'
    ' if not name.endswith(".log"))')],
  "docs/report", pd=FILLER + "xem `" + _DATED_LOG + "`")
M("M12", "DATED_ARTIFACT drops the `log` extension",
  [(r'    r"([A-Za-z0-9][A-Za-z0-9._-]*-20\d{2}-\d{2}-\d{2}\.(?:txt|log|json|md))(?![A-Za-z0-9._-])"',
    r'    r"([A-Za-z0-9][A-Za-z0-9._-]*-20\d{2}-\d{2}-\d{2}\.(?:txt|json|md))(?![A-Za-z0-9._-])"')],
  "docs/report", pd=FILLER + "xem `" + _DATED_LOG + "`")
M("M13", "VERIFICATION_REF never matches a name whose path contains `final-`",
  [(VERIF_REF,
    'VERIFICATION_REF = re.compile(r"docs/report/verification/'
    '((?![A-Za-z0-9._/-]*final-)[A-Za-z0-9._/-]+\\.(?:txt|log|json|md|html))")')],
  "docs/report", pv=FILLER + "xem " + _VERIF_FINAL)
M("M14", "_hits(): only scans files OUTSIDE docs/",
  [('    found = []\n    for rel, text in files:',
    '    found = []\n    for rel, text in ' + OUTSIDE_DOCS + ':')], "docs/report")
M("M15", "_missing_dated_artifacts(): only scans files OUTSIDE docs/",
  [('    missing = set()\n' + DATED_LOOP, '    missing = set()\n    for rel, text in ' + OUTSIDE_DOCS +
    ':\n        for i, line in enumerate(text.splitlines(), 1):\n            missing.update')], "docs/report")
M("M16", "_missing_verification_refs(): only scans files OUTSIDE docs/",
  [('    missing = set()\n' + VERIF_LOOP, '    missing = set()\n    for rel, text in ' + OUTSIDE_DOCS +
    ':\n        for i, line in enumerate(text.splitlines(), 1):\n'
    '            for name in VERIFICATION_REF.findall(line):')], "docs/report")
M("M17", "_existing_names(): no pruning (names under runs/ count as existing)",
  [('    names = set()\n    for dirpath, dirs, files in os.walk(REPO_ROOT):\n        dirs[:] = _pruned(dirs, dirpath)',
    '    names = set()\n    for dirpath, dirs, files in os.walk(REPO_ROOT):\n        dirs[:] = list(dirs)')],
  "docs/report", pd=FILLER + "xem `" + _RUNS_ONLY + "`")
M("M18", "_hits(): stops after the very first hit in the whole scan",
  [('            if rx.search(line):', '            if rx.search(line) and not found:')], "docs/report")
M("M19", "_hits(): only scans the FIRST file of the walk",
  [('    found = []\n    for rel, text in files:', '    found = []\n    for rel, text in files[:1]:')], "docs/report")
M("M20", "_missing_verification_refs(): only scans the FIRST file of the walk",
  [('    missing = set()\n' + VERIF_LOOP, '    missing = set()\n    for rel, text in files[:1]:\n'
    '        for i, line in enumerate(text.splitlines(), 1):\n'
    '            for name in VERIFICATION_REF.findall(line):')], "docs/report")
M("M21", "_missing_dated_artifacts(): only scans the FIRST file of the walk",
  [('    missing = set()\n' + DATED_LOOP, '    missing = set()\n    for rel, text in files[:1]:\n'
    '        for i, line in enumerate(text.splitlines(), 1):\n            missing.update')], "docs/report")
M("M22", "walk pin weakened: `len(read) > 400` -> `> 4`",
  [('    assert len(read) > 400, f"the walk yields only {len(read)} files"',
    '    assert len(read) > 4, f"the walk yields only {len(read)} files"')], "docs/report")
M("M23", "coverage pin loses `apps/dapp/src/lib/amount.ts`",
  [('    "apps/dapp/src/lib/amount.ts",\n', '')], "docs/report")
M("M24", "pruned-path pin narrowed to `runs/` only",
  [('    assert not any(rel.startswith(tuple(GENERATED_PATHS)) for rel in read), "a pruned path leaked in"',
    '    assert not any(rel.startswith(("runs/",)) for rel in read), "a pruned path leaked in"')], "docs/report")
M("M25", "_pruned(): GENERATED_PATHS compared without the directory prefix",
  [(PRUNED_RET, '    return [d for d in dirs if d not in SKIP_DIRS and f"{d}/" not in GENERATED_PATHS]')],
  "docs/report")
M("M26", "READ walk size threshold 2 MB -> 20 kB",
  [(WALK_SKIP, WALK_SKIP.replace("2_000_000", "20_000"))], "docs/report")
M("M27", "EXEMPT_PREFIXES gains `lab/`", [(EXEMPT, EXEMPT[:-1] + ', "lab/")')], "lab")
M("M28", "EXEMPT_PREFIXES gains `apps/`", [(EXEMPT, EXEMPT[:-1] + ', "apps/")')], "apps")
M("M29", "EXEMPT_PREFIXES gains `services/`", [(EXEMPT, EXEMPT[:-1] + ', "services/")')], "services")
M("M30", "EXEMPT_PREFIXES gains `packages/`", [(EXEMPT, EXEMPT[:-1] + ', "packages/")')], "packages")
M("M31", "GENERATED_DIRS gains `docs` (both walks prune the whole docs tree)",
  [(GEN_DIRS, GEN_DIRS + ' "docs",')], "docs")

# The three mutations the ninth wave added: they attack the read-walk coverage pin itself, which no
# earlier mutation could reach because the eighth wave's pin was a size threshold.
M("N01", "READ walk yields nothing (`or True` in the skip condition)",
  [(WALK_SKIP, WALK_SKIP[:-1] + " or True:")], "docs/report")
M("N02", "READ walk skips the whole `docs/` tree",
  [(WALK_SKIP, WALK_SKIP.replace('or "pnpm-lock" in rel',
                                 'or "pnpm-lock" in rel or rel.startswith("docs/")'))], "docs/report")
M("N03", "READ walk skips the whole `lab/` tree",
  [(WALK_SKIP, WALK_SKIP.replace('or "pnpm-lock" in rel',
                                 'or "pnpm-lock" in rel or rel.startswith("lab/")'))], "lab")

# The eleventh wave widened VERIFICATION_REF to sub-directories, added the log-section anchor rule and then
# hardened that rule against the shapes the same sentence takes in prose; these eleven mutations attack
# exactly those three additions.
M("N04", "VERIFICATION_REF drops `/` (a reference into a sub-directory is invisible)",
  [(VERIF_REF,
    'VERIFICATION_REF = re.compile(r"docs/report/verification/'
    '([A-Za-z0-9._-]+\\.(?:txt|log|json|md|html))")')],
  "docs/report", pv=FILLER + "xem " + _VERIF_SUB)
M("A01", "_has_section(): always True (every cited section counts as existing)",
  [(HAS_SECTION_RET, "    return True")], "docs/report")
M("A02", "_missing_log_sections(): the closing-commit mark excuses the whole file, not the line",
  [(MARK_ON_LINE, '            if _has_section(body, number) or CLOSING_COMMIT_MARK in flat:')],
  "docs/report", pa=PROBE_ANCHOR_MARK)
M("A03", "_missing_log_sections(): only scans files under `docs/`",
  [(SECTIONS_LOOP, '    for rel, text in (f for f in files if f[0].startswith("docs/")):\n'
                   '        lines = [line.lstrip("> \\t") for line in text.splitlines()]')], "lab")
M("A04", "_missing_log_sections(): a nickname with no log above it resolves to the tree-guard log",
  [(NICKNAME_FALLBACK, "                    log = before[-1].group(0) if before else TREE_GUARD_LOG")],
  "docs/report", pa=PROBE_ANCHOR_UNRESOLVED)
M("A05", "_missing_log_sections(): a `..` component is no longer refused",
  [('            if ".." in log.split("/"):', '            if False:')], "docs/report")
M("A06", "_missing_log_sections(): only scans the FIRST file of the walk",
  [(SECTIONS_LOOP, '    for rel, text in files[:1]:\n'
                   '        lines = [line.lstrip("> \\t") for line in text.splitlines()]')], "docs/report")
# The hardening of the anchor rule: one tolerance dropped per mutation, and the pin that names the shape has
# to catch it. Each probe is the shape the mutation makes invisible, so a pin that did not exist would let the
# mutation read as `undetected-but-silent` on the real walk.
M("A07", "LOG_SECTION_REF: the closing quote/bracket after the number is not allowed",
  [(CLOSER_LINE, '_CLOSER = r""')], "docs/report", pa=PROBE_ANCHOR_QUOTED)
M("A08", "LOG_SECTION_REF: the opening quote/bracket before the log is not allowed",
  [(OPENER_LINE, '_OPENER = r""')], "docs/report", pa=PROBE_ANCHOR_OPENER)
M("A09", "LOG_SECTION_REF: only the preposition `của` is accepted (a `trong` reference escapes)",
  [(PREP_LINE, '_PREP = r"của"')], "docs/report", pa=PROBE_ANCHOR_PREP)
M("A10", "LOG_SECTION_REF: only the `mục ` prefix is accepted (a `§N` reference escapes)",
  [(PREFIX_LINE, r'_PREFIX = r"mục[ \t]+"')], "docs/report", pa=PROBE_ANCHOR_SIGN)

# The closing-commit promise is attacked in its permissive direction only (A02). Deleting the mark
# instead of widening it is not a mutation of this harness: it makes the rule stricter, and on a tree that
# still owes the closing commit its section it turns the clean run red for a reason that has nothing to do
# with the edit being caught.


# --------------------------------------------------------------------------------------------- engine
def sha():
    return hashlib.sha256(GUARD.read_bytes()).hexdigest()


_SUMMARY_FAILED = re.compile(r"^FAILED (\S+)", re.M)
_SUMMARY_ERROR = re.compile(r"^ERROR (\S+)", re.M)
_BLOCK_HEAD = re.compile(r"^_{3,} (\S+) _{3,}\s*$")


def _traceback_blocks(out):
    """`{test name: every line of its traceback block}` — pytest prints one block per failed test."""
    blocks, name = {}, None
    for line in out.splitlines():
        head = _BLOCK_HEAD.match(line)
        if head:
            name = head.group(1)
            blocks.setdefault(name, [])
        elif name is not None:
            blocks[name].append(line)
    return blocks


def run():
    p = subprocess.run(
        [*DOCKER, "run", "--rm", "--init", "--user", OWNER, "-v", f"{ROOT}:/w", "-w", "/w", IMAGE,
         "pytest", "-q", "-p", "no:cacheprovider", *PATHS],
        capture_output=True, text=True, cwd=str(ROOT))
    out = p.stdout + p.stderr
    tail = [l for l in out.splitlines() if re.search(r"\b(passed|failed|error)\b", l)]
    summary = tail[-1] if tail else (out.strip().splitlines()[-1] if out.strip() else "")
    blocks = _traceback_blocks(out)
    failed = sorted(set(_SUMMARY_FAILED.findall(out)))
    errors = sorted(set(_SUMMARY_ERROR.findall(out)))
    # pytest names the block after the test function; the summary line carries the whole node id.
    asserts = {f: blocks.get(f.rsplit("::", 1)[-1].split("[")[0], []) for f in failed}
    first = next((l for l in out.splitlines() if l.startswith("E ") and "AssertionError" in l), "")
    if not first:
        first = next((l for l in out.splitlines() if l.startswith("E ")), "")
    return {"exit": p.returncode, "summary": summary.strip(), "failed": failed, "errors": errors,
            "asserts": asserts, "first_assert": first[:200]}


def apply_mutation(src, m):
    for old, new in m["edits"]:
        if src.count(old) != 1:
            raise SystemExit(f"{m['id']}: pattern occurs {src.count(old)} times: {old[:70]!r}")
        src = src.replace(old, new)
    compile(src, "guard", "exec")  # a mutation that does not compile never reaches the disk
    GUARD.write_text(src, encoding="utf-8")


def is_assertion_red(rec, expect_test=None, collateral=()):
    """True when a run is red because an assertion **of the guard itself** failed.

    Any other red run — docker missing, an image that will not start, a collection error, a failure in another
    test file — is not evidence that the edit was caught, so it is reported as `broken` instead of being
    counted as a catch (the tenth review wave found that this made a broken environment look like "0 escapes").
    The assertion is read from the traceback of `expect_test` — the test the planted rule lives in — and not
    from the first `E` line of the whole output, so another guard test failing cannot stand in for it (the
    eleventh wave's NIT-1). A run that also reports a pytest `ERROR` is `broken` whatever else it says.
    `collateral` names the tests a planted probe is allowed to break besides the guard (see `COLLATERAL`);
    every other failure still makes the run `broken`.
    """
    if rec["exit"] == 0 or rec["errors"] or not rec["failed"]:
        return False
    allowed = (GUARD_TEST + "::",) + tuple(f"{c}::" for c in collateral)
    if not all(f.startswith(allowed) for f in rec["failed"]):
        return False
    if expect_test is not None and expect_test not in rec["failed"]:
        return False
    targets = [expect_test] if expect_test else [f for f in rec["failed"] if f.startswith(GUARD_TEST + "::")]
    return any("AssertionError" in "\n".join(rec["asserts"].get(t, ())) for t in targets)


def state(rec, expect_test=None, collateral=()):
    """`green` | `red` (an assertion of the guard failed) | `broken` (red for any other reason)."""
    if rec["exit"] == 0:
        return "green"
    return "red" if is_assertion_red(rec, expect_test, collateral) else "broken"


def verdict(rec, pdir=""):
    clean = state(rec["clean"])
    if clean == "broken":
        return "BROKEN"
    if clean == "red":
        return "caught-by-pin"
    collateral = COLLATERAL.get(pdir, ())
    states = {rule: state(p, RULE_TEST[rule], collateral) for rule, p in rec["probes"].items()}
    if any(s == "green" for s in states.values()):
        return "ESCAPE"
    if any(s == "broken" for s in states.values()):
        return "BROKEN"
    return "undetected-but-silent"


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("ids", nargs="*", help="mutation ids to run (default: all, after the controls)")
    ap.add_argument("--allow-dirty", action="store_true", help="run on a tree with uncommitted changes")
    ap.add_argument("--workdir", type=pathlib.Path, default=pathlib.Path(tempfile.gettempdir()) / "ecc-guard-mutation")
    args = ap.parse_args()

    known = {m["id"] for m in MUTS}
    unknown = [i for i in args.ids if i not in known]
    if unknown:
        raise SystemExit(f"unknown mutation id(s): {', '.join(unknown)}")
    expected = len(args.ids) or len(MUTS)

    dirty = subprocess.run(["git", "status", "--porcelain"], cwd=str(ROOT), capture_output=True, text=True).stdout
    if dirty.strip() and not args.allow_dirty:
        raise SystemExit("the tree is dirty; commit first or pass --allow-dirty\n" + dirty)
    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=str(ROOT), capture_output=True, text=True).stdout.strip()

    args.workdir.mkdir(parents=True, exist_ok=True)
    backup = args.workdir / "guard-backup.py"
    shutil.copy2(GUARD, backup)
    src = backup.read_text(encoding="utf-8")
    expect_sha = hashlib.sha256(backup.read_bytes()).hexdigest()
    planted = []
    results = []
    finished = False

    def plant(dirrel, name, content):
        f = ROOT / dirrel / name
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(content + "\n", encoding="utf-8")
        planted.append(f)
        return f

    def unplant(files):
        for f in files:
            try:
                f.unlink()
            except OSError:
                pass
            if f in planted:
                planted.remove(f)

    def restore():
        shutil.copy2(backup, GUARD)
        assert sha() == expect_sha, f"restore failed, sha={sha()}"

    print(f"=== tree {head} ===\n{expect_sha}  {GUARD_TEST}")
    ctrl, exit_code = {}, 0
    try:
        if not args.ids:
            for d in sorted({m["pdir"] for m in MUTS}):
                ctrl[d] = {}
                for rule, content in (("hits", PROBE_HITS), ("verif", PROBE_VERIF),
                                      ("dated", PROBE_DATED), ("anchor", PROBE_ANCHOR),
                                      ("profile", PROBE_PROFILE)):
                    f = plant(d, PROBE_NAME, content)
                    r = run()
                    unplant([f])
                    r["red"] = state(r, RULE_TEST[rule], COLLATERAL.get(d, ())) == "red"
                    ctrl[d][rule] = r
                    print(f"control {d:32s} {rule:8s} exit={r['exit']} red={r['red']} {r['summary']}")
            results.append({"id": "CONTROL", "desc": "unmutated guard", "clean": None, "probes": ctrl})

        for m in MUTS:
            if args.ids and m["id"] not in args.ids:
                continue
            restore()
            apply_mutation(src, m)
            clean = run()
            probes = {}
            if clean["exit"] == 0:
                for rule, content in (("hits", m["ph"]), ("verif", m["pv"]), ("dated", m["pd"]),
                                      ("anchor", m["pa"]), ("profile", m["pp"])):
                    f = plant(m["pdir"], PROBE_NAME, content)
                    probes[rule] = run()
                    unplant([f])
            rec = {"id": m["id"], "desc": m["desc"], "pdir": m["pdir"], "clean": clean,
                   "probes": probes, "verdict": verdict({"clean": clean, "probes": probes}, m["pdir"])}
            results.append(rec)
            print(f"{m['id']}: {m['desc']}  [{rec['verdict']}]")
            print(f"   clean  -> exit={clean['exit']} {clean['summary']}")
            if clean["first_assert"]:
                print(f"   assert -> {clean['first_assert']}")
            for k, v in probes.items():
                print(f"   {k:8s}-> exit={v['exit']} {v['summary']}")
            sys.stdout.flush()
        finished = True
    finally:
        unplant(list(planted))
        restore()
        (args.workdir / "results.json").write_text(json.dumps(results, indent=1, ensure_ascii=False),
                                                   encoding="utf-8")
        print("RESTORED sha:", sha(), "expected:", expect_sha)
        ran = sum(1 for r in results if r["id"] != "CONTROL")
        escapes = [r["id"] for r in results if r.get("verdict") == "ESCAPE"]
        broken = [r["id"] for r in results if r.get("verdict") == "BROKEN"]
        if not finished or ran != expected:
            print(f"INCOMPLETE: {ran} of {expected} mutations ran — this run proves nothing")
            exit_code = 1
        print(f"mutations: {ran}  escapes: {len(escapes)} {escapes}  broken: {len(broken)} {broken}")
        if args.ids:
            print("controls: SKIPPED (subset run — not evidence that the tree is healthy)")
        else:
            not_red = [f"{d}/{rule}" for d, rules in ctrl.items() for rule, r in rules.items() if not r["red"]]
            print(f"controls not red: {len(not_red)} {not_red}")
            if not_red:
                exit_code = 1
        if escapes or broken:
            exit_code = 1
    sys.exit(exit_code)


if __name__ == "__main__":
    main()
