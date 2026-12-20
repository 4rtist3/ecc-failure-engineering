#!/usr/bin/env python3
"""Adversarial mutation harness for the dangling-reference guard (`lab/tests/test_no_dangling_refs.py`).

Every mutation is a one-line edit of the guard, applied to the real repository, run through the five-file
report-guard subset inside `ecclab/lab`, and reverted. The ninth review wave measured, in a read-only
review copy that is not committed here, the shape this harness exists to keep at zero: 17 of 31
one-line edits silenced a rule while the suite stayed green.

Per mutation it measures two things:

* `clean` — the mutated guard with nothing planted. Red means a pin already catches the edit: a value pin
  on the filters, the read-walk coverage pin, or a synthetic pin on a rule. Since the twelfth wave a red
  run only counts when it is a **newly** red guard test: the harness runs the pristine guard first and
  remembers which tests were already failing, so a tree that is red before any edit can no longer be read
  as "the edit was caught" — that verdict is `unresolved-red-baseline`: the run is red only because of
  failures that predate the edit, so nothing was measured for it and the harness exits non-zero.
* the probes the mutation declares — planted on line 5 of a file in the directory the mutation targets (so
  an edit that reads only the first three lines, only the first file, or only files outside `docs/` really
  does silence something). Each mutation declares the rules it can plausibly affect, and each rule carries
  the probe for the shape that mutation removes, so a branch no probe exercises is a branch the harness
  does not claim to cover.

ESCAPE is the only bad verdict: `clean` green **and** at least one declared probe green.
`undetected-but-silent` means `clean` stayed green and every probe the mutation declares still went red —
which includes the case where the edit only weakens a pin, and the case where the edit silently removed
one alternative of a multi-alternative regex whose pin happens to be gone too. It is not a failure and the
exit code stays 0, so the summary line counts it and prints its ids next to the `escapes` line: read on its
own, `escapes: 0` would say "no rule was silenced", not "nothing got through".

A run only counts as red when an assertion **of the guard itself** failed (`state()`); a red run for any other
reason — no docker, a missing image, a collection error, a failure in another test file — is `broken`, not a
catch, so a broken environment can no longer be reported as "0 escapes". The assertion is read from the
traceback of the test the rule lives in, not from the first `E` line of the whole output. The one exception is
declared in `COLLATERAL`: a test that a planted probe breaks by construction (the `evidence/` bundle check) may
co-fail without making the run `broken`. When the controls run (no `--ids`), every control has to be red; a
subset run says `controls: SKIPPED`, and a run that did not finish says `INCOMPLETE` — neither may be read as
"0 escapes". The script exits non-zero when a control is not red, when the pristine baseline is not green,
when a mutation escapes, when any run is broken, when a mutation's clean run is red only in a guard test it
does not declare (`caught-by-unrelated-pin` — the rule it declares was then never probed), or when the run
did not finish.

The control phase runs before any mutation and on the pristine guard: the default probe of every rule in every
directory a mutation targets, plus every distinct probe the mutation table declares. A probe the unmutated
guard does not report is a broken probe, not a pass.

Run on a clean tree, from anywhere:

    python3 scripts/tests/guard_mutation_harness.py              # controls, then every mutation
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


def _docker_argv() -> list[str]:
    """`docker` when this user can talk to the daemon, else `sudo -n docker`, else `sudo docker`.

    The Makefile exports DOCKER, so `make guard-mutation` never reaches the probe. It exists for a direct
    `python3 scripts/tests/guard_mutation_harness.py` call: the old fixed `sudo -n docker` default reported every
    run as "broken" on a host whose operator is in the docker group but whose sudo asks for a password.
    An exported `sudo docker` gains `-n`: this tool runs unattended and must fail fast, never hang on a prompt.
    """
    env = os.environ.get("DOCKER")
    if env:
        argv = env.split()
        if argv and argv[0] == "sudo" and "-n" not in argv[1:]:
            argv.insert(1, "-n")
        return argv
    for cand in ("docker", "sudo -n docker", "sudo docker"):
        try:
            subprocess.run([*cand.split(), "info"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           check=True, timeout=60)
            return cand.split()
        except (OSError, subprocess.SubprocessError):
            continue
    return ["docker"]


DOCKER = _docker_argv()
IMAGE = os.environ.get("LAB_IMAGE", "ecclab/lab")
OWNER = f"{os.getuid()}:{os.getgid()}"
#: Where the container mounts the repository. The `//` probe below is an absolute path that only resolves
#: because of this mount, so the two must never drift apart.
MOUNT = "/w"
PROBE_NAME = "zz-mutation-probe.txt"
GUARD_TEST = "lab/tests/test_no_dangling_refs.py"
#: The guard test each rule lives in, so that a red run is attributed to the rule that was planted.
RULE_TEST = {
    "hits": f"{GUARD_TEST}::test_no_dangling_doc_references",
    "verif": f"{GUARD_TEST}::test_no_dangling_doc_references",
    "dated": f"{GUARD_TEST}::test_no_dangling_doc_references",
    "anchor": f"{GUARD_TEST}::test_no_dangling_doc_references",
    "claim": f"{GUARD_TEST}::test_no_dangling_doc_references",
    "profile": f"{GUARD_TEST}::test_no_old_vulnerable_profile_vocabulary",
}
ALL_RULES = ("hits", "verif", "dated", "anchor", "claim", "profile")
#: The `M()` keyword that carries the probe of each rule.
PROBE_KEY = {"hits": "ph", "verif": "pv", "dated": "pd", "anchor": "pa", "claim": "pc", "profile": "pp"}
#: Where the control matrix plants a rule whose probe cannot be red in every directory: the numeric-claim
#: rule does not read a closed record (`docs/report/verification/**`, `docs/report/independent-review.md`) at
#: all, so a claim planted there is exempt BY DESIGN and the control would read as "not red".
CONTROL_PDIR = {"claim": "docs"}

#: Tests that legitimately co-fail when a probe file is planted in a directory, because they enforce that the
#: directory holds nothing but what is listed. A run that fails there **and** in the guard is still a guard
#: catch: planting a probe in `evidence/` also breaks the bundle check of `test_manifest.py`, and without this
#: allowance the four `evidence/` controls read as "not red" and a healthy tree exits non-zero.
COLLATERAL = {"evidence": ("lab/tests/test_manifest.py",)}

# --------------------------------------------------------------------------------------------- probes
# The violation sits on line 5 so that "only the first three lines" is a real mutation.
FILLER = "1\n2\n3\n4\n"
_DELETED_PATH = "docs/" + "plans" + "/old.md"
_VERIF_PREFIX = "docs/report/" + "verification" + "/"
_VERIF_PATH = _VERIF_PREFIX + "zz-nope.txt"
_VERIF_FINAL = _VERIF_PREFIX + "final-zz-nope.txt"
_VERIF_SUB = _VERIF_PREFIX + "zz-sub/zz-nope.txt"
_VERIF_JSONL = _VERIF_PREFIX + "zz-nope.jsonl"
_VERIF_HTML = _VERIF_PREFIX + "zz-nope.html"
_VERIF_SUFFIXED = _VERIF_PREFIX + "zz-nope.txt.bak"
#: A reference whose name restarts at the filesystem root. `Path` joins it as an absolute path, so without
#: the refusal in `_missing_verification_refs` it would resolve — against the container mount, not the repo.
_VERIF_ABSOLUTE = _VERIF_PREFIX + MOUNT + _VERIF_PREFIX + "final-tree-guard-2026-12-19.txt"
_DATED_TXT = "zz-probe-" + "2026-12-19" + ".txt"
_DATED_LOG = "zz-probe-" + "2026-12-19" + ".log"
_DATED_JSON = "zz-probe-" + "2026-12-19" + ".json"
_RUNS_ONLY = "zz-runsonly-" + "2026-12-19" + ".txt"
_OLD_PROFILE_ASSIGNMENT = "PROFILE=" + "vulnerable"
_OLD_PROFILE_FLAG = "--profile " + "vulnerable"
_OLD_PROFILE_YAML = "deploy/profiles/" + "vulnerable" + ".yaml"
_OLD_PROFILE_WORD = "the " + "vulnerable" + " profile"
_OLD_PROFILE_LIST = "standard," + "vulnerable"
_PDF = "security-" + "architecture.pdf"
_DOCX = "security-" + "architecture.docx"
_SPIKES_DOTTED = "lab" + ".spikes"
_PROPOSAL = "Proposal_Master_Topic14_ECC" + ".docx"
_Q_FILE = "docs/experiments/Q3-" + "chain.md"
# The log-section anchor: every piece stays split, because a file that writes the reference out in full is
# itself a reference the guard reports.
_ANCHOR_MISSING = "mục " + "99"
_ANCHOR_PRESENT = "mục " + "8"
_ANCHOR_OF = " của "
_TREE_LOG = "docs/report/" + "verification" + "/final-tree-guard-2026-12-19.txt"
_OTHER_LOG = "docs/report/" + "verification" + "/final-measurement-2026-12-19.txt"
_MARK = "do commit " + "đóng đợt thêm vào"
_SAME_FILE = "cùng " + "tệp"
#: A section that does exist, named through a path that climbs out of the directory and straight back in:
#: the refusal is the only thing that reports it, so it is the probe for a mutation that drops the refusal.
_ANCHOR_DOTDOT_LOG = _VERIF_PREFIX + ".." + "/verification/final-tree-guard-2026-12-19.txt"


def _next_section(rel):
    """The one section a closing commit may still append to `rel` — the rule the guard itself applies."""
    try:
        body = (ROOT / rel).read_text(encoding="utf-8")
    except OSError:
        body = ""
    found = re.findall(r"^#{2,4} (\d+)(?:[ \t]|$|\.(?!\d))", body, re.M)
    return str(max((int(n) for n in found), default=0) + 1)


PROBE_HITS = FILLER + "xem " + _DELETED_PATH
PROBE_VERIF = FILLER + "xem " + _VERIF_PATH
PROBE_DATED = FILLER + "xem `" + _DATED_TXT + "`"
PROBE_PROFILE = FILLER + _OLD_PROFILE_ASSIGNMENT
PROBE_ANCHOR = FILLER + "xem " + _ANCHOR_MISSING + _ANCHOR_OF + "`" + _TREE_LOG + "`"
DEFAULT_PROBES = {"hits": PROBE_HITS, "verif": PROBE_VERIF, "dated": PROBE_DATED,
                  "anchor": PROBE_ANCHOR, "profile": PROBE_PROFILE}
#: a nickname with no log named above it — reported because it cannot be checked
PROBE_ANCHOR_UNRESOLVED = FILLER + "xem " + _ANCHOR_PRESENT + _ANCHOR_OF + _SAME_FILE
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
#: the promise the closing commit may make, and the three things that narrow it: the mark has to sit on the
#: line that carries the reference, the log has to be the tree-guard log, the section has to be the next one
PROBE_ANCHOR_MARK_NEXT_LINE = (FILLER + "xem mục " + _next_section(_TREE_LOG) + _ANCHOR_OF + "`" + _TREE_LOG
                               + "`\n(" + _MARK + ")")
PROBE_ANCHOR_MARK_OTHER_LOG = (FILLER + "xem mục " + _next_section(_OTHER_LOG) + _ANCHOR_OF + "`" + _OTHER_LOG
                               + "` (" + _MARK + ")")
PROBE_ANCHOR_MARK_ANY_NUMBER = (FILLER + "xem " + _ANCHOR_MISSING + _ANCHOR_OF + "`" + _TREE_LOG + "` ("
                                + _MARK + ")")
#: two logs named above a nickname: the nearest one is the one that counts, not the first
PROBE_ANCHOR_NEAREST = (FILLER + "xem `" + _TREE_LOG + "`\nxem `" + _OTHER_LOG + "`\nxem "
                        + _ANCHOR_PRESENT + _ANCHOR_OF + _SAME_FILE)
#: a section that exists, reached through a path that climbs out of the directory and back in
PROBE_ANCHOR_DOTDOT = FILLER + "xem " + _ANCHOR_PRESENT + _ANCHOR_OF + "`" + _ANCHOR_DOTDOT_LOG + "`"
#: a reference that straddles the one line break `_GAP` allows, behind a blockquote marker
PROBE_ANCHOR_SPLIT = FILLER + "xem " + _ANCHOR_MISSING + _ANCHOR_OF + "\n> `" + _TREE_LOG + "`"
#: one probe per branch of the two multi-branch rules, and one per extension of the two file-name rules
PROBE_HITS_PDF = FILLER + "xem " + _PDF
PROBE_HITS_DOCX = FILLER + "xem " + _DOCX
PROBE_HITS_DOTTED = FILLER + "xem " + _SPIKES_DOTTED
PROBE_HITS_PROPOSAL = FILLER + "xem " + _PROPOSAL
PROBE_HITS_Q = FILLER + "xem " + _Q_FILE
PROBE_PROFILE_FLAG = FILLER + _OLD_PROFILE_FLAG
PROBE_PROFILE_YAML = FILLER + _OLD_PROFILE_YAML
PROBE_PROFILE_WORD = FILLER + _OLD_PROFILE_WORD
PROBE_PROFILE_LIST = FILLER + _OLD_PROFILE_LIST
PROBE_DATED_JSON = FILLER + "xem `" + _DATED_JSON + "`"
PROBE_VERIF_JSONL = FILLER + "xem " + _VERIF_JSONL
PROBE_VERIF_HTML = FILLER + "xem " + _VERIF_HTML
PROBE_VERIF_SUFFIXED = FILLER + "xem " + _VERIF_SUFFIXED
PROBE_VERIF_ABSOLUTE = FILLER + "xem " + _VERIF_ABSOLUTE
#: the shapes the fourteenth wave added: a prefix in another case, a reference that straddles one line break
#: after the prefix and after a `/` inside the name, a directory-shaped reference, and the dated names the
#: widened DATED_ARTIFACT now reads (a `.csv` and an upper-case extension, a name written WITH a prefix that
#: does not resolve there)
PROBE_VERIF_UPPER = FILLER + "xem " + "Docs/Report/" + "Verification" + "/zz-nope.txt"
PROBE_VERIF_SPLIT_PREFIX = FILLER + "xem " + _VERIF_PREFIX + "\nzz-nope.txt"
PROBE_VERIF_SPLIT_SLASH = FILLER + "xem " + _VERIF_PREFIX + "zz-sub/\nzz-nope.txt"
PROBE_VERIF_DIR = FILLER + "xem " + _VERIF_PREFIX + "zz-nope-dir/"
PROBE_DATED_CSV = FILLER + "xem `" + "zz-probe-" + "2026-12-19" + ".csv`"
PROBE_DATED_UPPER = FILLER + "xem `" + "zz-probe-" + "2026-12-19" + ".TXT`"
PROBE_DATED_PREFIXED = FILLER + "xem `" + "docs/zz-nodir/" + "final-measurement-" + "2026-12-19" + ".txt`"
PROBE_PROFILE_JSON = FILLER + '{"profile": "' + "vulnerable" + '"}'

# ------------------------------------------------------------------------------------------ mutations
MUTS = []


def _claim_probe(wrong_pdirs=False):
    """A numeric claim the guard has to report, built from the table itself so it can never go stale.

    Assembled at run time on purpose: a literal `N mutation` written in this file would be a claim the guard
    reads (this file is scanned), and the guard would then have to agree with it.
    """
    mutations = len(MUTS)
    pdirs = len({m["pdir"] for m in MUTS})
    if wrong_pdirs:
        return FILLER + f"bộ canh có {mutations} mutation trên {pdirs + 1} thư mục"
    return FILLER + f"bộ canh có {mutations + 1} mutation"


def _default_probe(rule):
    return _claim_probe() if rule == "claim" else DEFAULT_PROBES[rule]


def M(mid, desc, edits, pdir, probes=None, **overrides):
    """One mutation: the exact source edits, the directory its probe is planted in, the rules it declares.

    `probes` defaults to every rule; a mutation that can only affect one rule declares that one, so the
    harness plants the shape that mutation removes instead of one shape per rule, none of which it exercises. An
    empty list declares nothing: an edit that can only ADD reports — a widened gap, a dropped lookahead —
    silences no shape, so no probe can stand in for it and only a pin can catch it.
    """
    unknown = set(overrides) - set(PROBE_KEY.values())
    if unknown:
        raise SystemExit(f"{mid}: unknown probe override(s): {sorted(unknown)}")
    declared = list(ALL_RULES if probes is None else probes)
    if set(declared) - set(ALL_RULES):
        raise SystemExit(f"{mid}: unknown rule(s): {sorted(set(declared) - set(ALL_RULES))}")
    rec = dict(id=mid, desc=desc, edits=edits, pdir=pdir, probes=declared)
    for rule, key in PROBE_KEY.items():
        rec[key] = overrides.get(key) or _default_probe(rule)
    MUTS.append(rec)


PRUNED_RET = '    return [d for d in dirs if d not in SKIP_DIRS and f"{prefix}{d}/" not in GENERATED_PATHS]'
EXEMPT = 'EXEMPT_PREFIXES = ("docs/superpowers/", ".superpowers/", "lab/tests/", "services/backend/test/")'
GEN_DIRS = 'GENERATED_DIRS = {"runtime", ".venv", "__pycache__", "out", "cache", "dist", "build", "broadcast",'
WALK_SKIP = '            if rel.startswith(EXEMPT_PREFIXES) or "pnpm-lock" in rel or path.stat().st_size > 2_000_000:'
HITS_LOOP = ('    for rel, text in files:\n        for i, line in enumerate(text.splitlines(), 1):\n'
             '            if rx.search(line):')
HITS_OPEN = '    found = []\n    for rel, text in files:'
VERIF_SCAN = '        flat = "\\n".join(line.lstrip("> \\t") for line in text.splitlines())'
VERIF_SCAN_FIRST3 = '        flat = "\\n".join(line.lstrip("> \\t") for line in text.splitlines()[:3])'
VERIF_LOOP = '    for rel, text in files:\n' + VERIF_SCAN
DATED_LOOP = ('    for rel, text in files:\n        for i, line in enumerate(text.splitlines(), 1):\n'
              '            missing.update')
FIRST_THREE = 'for i, line in [(i, l) for i, l in enumerate(text.splitlines(), 1) if i <= 3]'
OUTSIDE_DOCS = '(f for f in files if not f[0].startswith("docs/"))'
#: The fragments of VERIFICATION_REF. The twelfth wave made the regex three lines long, so every mutation
#: patches the one fragment it attacks instead of the whole statement; the fourteenth wave widened it (a
#: case-insensitive prefix, a line break after the prefix and after every `/`) and added the directory rule.
VERIF_PREFIX = r'(?i:docs/report/verification/)(?:\n[ \t]*)?((?:[A-Za-z0-9._-]|/(?:\n[ \t]*)?)+'
VERIF_NAME = r'((?:[A-Za-z0-9._-]|/(?:\n[ \t]*)?)+\.'
VERIF_EXT = r'(?:txt|log|json|jsonl|md|html)'
VERIF_SUFFIX = r')(?:\.[A-Za-z0-9]+)*)"'
VERIF_LOOKAHEAD = '    r"(?![A-Za-z0-9._/-])")'
VERIF_REFUSAL = '                if "" in parts or ".." in parts:'
VERIF_ISFILE = '                if not (base.is_dir() if is_dir else base.is_file()):'
VERIF_RULES = '        for rx, is_dir in ((VERIFICATION_REF, False), (VERIFICATION_DIR, True)):'
VERIF_FILE_BEFORE_DIR = '                if is_dir and m.start() in file_starts:'
VERIF_DIR_DOTDOT = '                if is_dir and ".." in parts:'
#: The fragments of DATED_ARTIFACT and of the path-aware resolution the fourteenth wave added.
DATED_EXT = r'\.(?i:txt|log|json|md|jsonl|csv|html|png))"'
DATED_CALL = ('            missing.update(f"{rel}:{i}: {name}" for name in '
              '_missing_dated_names(line, known, rel))')
DATED_RESOLVE = '        if not ((REPO_ROOT / prefix / name).is_file() or (here / prefix / name).is_file()):'
#: The fragments of the numeric-claim rule and of the OLD_PROFILE alternative the same wave added.
CLAIM_RETURN = '    return sorted(wrong)'
CLAIM_COUNT = '        mutations += 1'
CLAIM_DIRS = '            if d and int(d.group(1)) != pdirs:'
CLAIM_EXEMPT = '        if rel.startswith(CLOSED_RECORD_PREFIXES):'
QUOTED_KEY_ALT = r'''r"(?i:[\"']profile[\"'][ \t]*[:=][ \t]*[`'\"]?vulnerable\b)"'''
SECTIONS_LOOP = ('    for rel, text in files:\n'
                 '        lines = [line.lstrip("> \\t") for line in text.splitlines()]')
HAS_SECTION_RET = r'    return re.search(rf"^#{{2,4}} {re.escape(number)}(?:[ \t]|$|\.(?!\d))", body, re.M) is not None'
NICKNAME_FALLBACK = '                    log = before[-1].group(0) if before else None'
LOG_REFUSAL = '            if ".." in log.split("/"):'
#: The three conditions that narrow the closing-commit promise: the mark on the line that carries the
#: reference, the tree-guard log, and the very next section of that log.
MARK_ON_LINE = 'CLOSING_COMMIT_MARK in lines[i]'
MARK_LOG_COND = ' and log == TREE_GUARD_LOG'
MARK_NUMBER_COND = ' and number == _next_section(body)'
# The five constants the hardened anchor rule is built from. `_CLOSER`, `_OPENER`, `_PREP` and `_PREFIX` are
# patched by exactly one mutation each (A07–A10); `_GAP` is patched in both directions (X22 widens it, X23
# narrows it), because a gap that allows two line breaks and a gap that allows none break two different pins.
CLOSER_LINE = r'''_CLOSER = r"[”\"'’)\]]?"'''
OPENER_LINE = r'''_OPENER = r"[“\"'‘(\[]?"'''
PREP_LINE = r'''_PREP = r"(?:của|trong|trên|tại|ở)"'''
PREFIX_LINE = r'''_PREFIX = r"(?:mục[ \t]+§?[ \t]*|§[ \t]*)"'''
GAP_LINE = r'''_GAP = r"[ \t]*(?:\n[ \t]*)?"'''

M("M01", "_pruned(): drop the sub-directory named `prose`",
  [(PRUNED_RET, PRUNED_RET[:-1] + ' and d != "prose"]')], "docs/report/prose")
M("M02", "EXEMPT_PREFIXES gains `docs/report/prose/`",
  [(EXEMPT, EXEMPT[:-1] + ', "docs/report/prose/")')], "docs/report/prose")
# M03 and M06 plant in `docs/report/verification`, a closed record the numeric-claim rule never reads, so a
# `claim` probe there can never be red and declaring it would make the control matrix fail by construction (the
# first full run of this table did exactly that). They declare the five rules the edit can silence; a rule that
# cannot be probed in the mutation's own directory is left out rather than relocated, so a future mutation that
# declares one fails loudly instead of being measured in a directory it does not plant in.
M("M03", "EXEMPT_PREFIXES gains `docs/report/verification/`",
  [(EXEMPT, EXEMPT[:-1] + ', "docs/report/verification/")')], "docs/report/verification",
  probes=["hits", "verif", "dated", "anchor", "profile"])
M("M04", "EXEMPT_PREFIXES gains `evidence/`", [(EXEMPT, EXEMPT[:-1] + ', "evidence/")')], "evidence")
M("M05", "GENERATED_DIRS gains `evidence` (both walks)", [(GEN_DIRS, GEN_DIRS + ' "evidence",')], "evidence")
M("M06", "READ walk skips any path containing `verification`",
  [(WALK_SKIP, WALK_SKIP.replace('or "pnpm-lock" in rel', 'or "pnpm-lock" in rel or "verification" in rel'))],
  "docs/report/verification", probes=["hits", "verif", "dated", "anchor", "profile"])
M("M07", "_hits(): only the first 3 lines of each file",
  [(HITS_LOOP, HITS_LOOP.replace("for i, line in enumerate(text.splitlines(), 1)", FIRST_THREE))],
  "docs/report", probes=["hits", "profile"])
M("M08", "_missing_verification_refs(): only the first 3 lines of each file",
  [(VERIF_SCAN, VERIF_SCAN_FIRST3)],
  "docs/report", probes=["verif"])
M("M09", "_missing_dated_artifacts(): only the first 3 lines of each file",
  [(DATED_LOOP, DATED_LOOP.replace("for i, line in enumerate(text.splitlines(), 1)", FIRST_THREE))],
  "docs/report", probes=["dated"])
M("M10", "_missing_verification_refs(): never reports a `final-*` name",
  [(VERIF_ISFILE, VERIF_ISFILE[:-1] + ' and not name.startswith("final-"):')],
  "docs/report", probes=["verif"], pv=FILLER + "xem " + _VERIF_FINAL)
M("M11", "_missing_dated_artifacts(): never reports a `.log` name",
  [(DATED_CALL, DATED_CALL[:-1] + ' if not name.endswith(".log"))')],
  "docs/report", probes=["dated"], pd=FILLER + "xem `" + _DATED_LOG + "`")
M("M12", "DATED_ARTIFACT drops the `log` extension",
  [(DATED_EXT, r'\.(?i:txt|json|md|jsonl|csv|html|png))"')],
  "docs/report", probes=["dated"], pd=FILLER + "xem `" + _DATED_LOG + "`")
M("M13", "VERIFICATION_REF never matches a name whose path contains `final-`",
  [(VERIF_NAME, r'((?![A-Za-z0-9._/-]*final-)(?:[A-Za-z0-9._-]|/(?:\n[ \t]*)?)+\.')],
  "docs/report", probes=["verif"], pv=FILLER + "xem " + _VERIF_FINAL)
M("M14", "_hits(): only scans files OUTSIDE docs/",
  [(HITS_OPEN, '    found = []\n    for rel, text in ' + OUTSIDE_DOCS + ':')],
  "docs/report", probes=["hits", "profile"])
M("M15", "_missing_dated_artifacts(): only scans files OUTSIDE docs/",
  [('    missing = set()\n' + DATED_LOOP, '    missing = set()\n    for rel, text in ' + OUTSIDE_DOCS +
    ':\n        for i, line in enumerate(text.splitlines(), 1):\n            missing.update')],
  "docs/report", probes=["dated"])
M("M16", "_missing_verification_refs(): only scans files OUTSIDE docs/",
  [('    missing = set()\n' + VERIF_LOOP,
    '    missing = set()\n    for rel, text in ' + OUTSIDE_DOCS + ':\n' + VERIF_SCAN)],
  "docs/report", probes=["verif"])
M("M17", "_existing_names(): no pruning (names under runs/ count as existing)",
  [('    names = set()\n    for dirpath, dirs, files in os.walk(REPO_ROOT):\n        dirs[:] = _pruned(dirs, dirpath)',
    '    names = set()\n    for dirpath, dirs, files in os.walk(REPO_ROOT):\n        dirs[:] = list(dirs)')],
  "docs/report", probes=["dated"], pd=FILLER + "xem `" + _RUNS_ONLY + "`")
M("M18", "_hits(): stops after the very first hit in the whole scan",
  [('            if rx.search(line):', '            if rx.search(line) and not found:')],
  "docs/report", probes=["hits", "profile"])
M("M19", "_hits(): only scans the FIRST file of the walk",
  [(HITS_OPEN, '    found = []\n    for rel, text in files[:1]:')],
  "docs/report", probes=["hits", "profile"])
M("M20", "_missing_verification_refs(): only scans the FIRST file of the walk",
  [('    missing = set()\n' + VERIF_LOOP,
    '    missing = set()\n    for rel, text in files[:1]:\n' + VERIF_SCAN)],
  "docs/report", probes=["verif"])
M("M21", "_missing_dated_artifacts(): only scans the FIRST file of the walk",
  [('    missing = set()\n' + DATED_LOOP, '    missing = set()\n    for rel, text in files[:1]:\n'
    '        for i, line in enumerate(text.splitlines(), 1):\n            missing.update')],
  "docs/report", probes=["dated"])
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
  [(VERIF_NAME, r'([A-Za-z0-9._-]+\.')],
  "docs/report", probes=["verif"], pv=FILLER + "xem " + _VERIF_SUB)
M("A01", "_has_section(): always True (every cited section counts as existing)",
  [(HAS_SECTION_RET, "    return True")], "docs/report", probes=["anchor"])
M("A02", "_missing_log_sections(): the closing-commit mark excuses the whole file, not the line",
  [(MARK_ON_LINE, "CLOSING_COMMIT_MARK in flat")], "docs/report", probes=["anchor"],
  pa=PROBE_ANCHOR_MARK_NEXT_LINE)
M("A03", "_missing_log_sections(): only scans files under `docs/`",
  [(SECTIONS_LOOP, '    for rel, text in (f for f in files if f[0].startswith("docs/")):\n'
                   '        lines = [line.lstrip("> \\t") for line in text.splitlines()]')],
  "lab", probes=["anchor"])
M("A04", "_missing_log_sections(): a nickname with no log above it resolves to the tree-guard log",
  [(NICKNAME_FALLBACK, "                    log = before[-1].group(0) if before else TREE_GUARD_LOG")],
  "docs/report", probes=["anchor"], pa=PROBE_ANCHOR_UNRESOLVED)
M("A05", "_missing_log_sections() and _missing_verification_refs(): a `..` component is no longer refused",
  [(LOG_REFUSAL, "            if False:"),
   (VERIF_REFUSAL, '                if "" in parts:')],
  "docs/report", probes=["anchor"], pa=PROBE_ANCHOR_DOTDOT)
M("A06", "_missing_log_sections(): only scans the FIRST file of the walk",
  [(SECTIONS_LOOP, '    for rel, text in files[:1]:\n'
                   '        lines = [line.lstrip("> \\t") for line in text.splitlines()]')],
  "docs/report", probes=["anchor"])
# The hardening of the anchor rule: one tolerance dropped per mutation, and the pin that names the shape has
# to catch it. Each probe is the shape the mutation makes invisible, so a pin that did not exist would let the
# mutation read as `undetected-but-silent` on the real walk.
M("A07", "LOG_SECTION_REF: the closing quote/bracket after the number is not allowed",
  [(CLOSER_LINE, '_CLOSER = r""')], "docs/report", probes=["anchor"], pa=PROBE_ANCHOR_QUOTED)
M("A08", "LOG_SECTION_REF: the opening quote/bracket before the log is not allowed",
  [(OPENER_LINE, '_OPENER = r""')], "docs/report", probes=["anchor"], pa=PROBE_ANCHOR_OPENER)
M("A09", "LOG_SECTION_REF: only the preposition `của` is accepted (a `trong` reference escapes)",
  [(PREP_LINE, '_PREP = r"của"')], "docs/report", probes=["anchor"], pa=PROBE_ANCHOR_PREP)
M("A10", "LOG_SECTION_REF: only the `mục ` prefix is accepted (a `§N` reference escapes)",
  [(PREFIX_LINE, r'_PREFIX = r"mục[ \t]+"')], "docs/report", probes=["anchor"], pa=PROBE_ANCHOR_SIGN)

# The twelfth wave narrowed the closing-commit promise to the tree-guard log and to the one section a
# closing commit may still append to it; these two mutations attack the narrowing itself, each with the
# probe that names the sentence the narrowing is what keeps out.
M("A11", "_missing_log_sections(): the promise excuses a section of ANY log",
  [(MARK_LOG_COND, " and True")], "docs/report", probes=["anchor"], pa=PROBE_ANCHOR_MARK_OTHER_LOG)
M("A12", "_missing_log_sections(): the promise excuses a section that will never exist",
  [(MARK_NUMBER_COND, " and True")], "docs/report", probes=["anchor"], pa=PROBE_ANCHOR_MARK_ANY_NUMBER)

# The twelfth wave pinned every branch of every multi-branch rule, so that an alternative that disappears is
# an alternative a pin catches. These mutations remove one branch each; the probe each one declares is the
# shape that branch is the only one to see.
M("X01", "DELETED_PATHS: the `pdf` branch of the binary export is gone",
  [(r"security-architecture\.(?:pdf|docx)", r"security-architecture\.(?:docx)")],
  "docs/report", probes=["hits"], ph=PROBE_HITS_PDF)
M("X02", "DELETED_PATHS: the `docx` branch of the binary export is gone",
  [(r"security-architecture\.(?:pdf|docx)", r"security-architecture\.(?:pdf)")],
  "docs/report", probes=["hits"], ph=PROBE_HITS_DOCX)
M("X03", "DELETED_PATHS: the dotted import form of the spike module is gone",
  [("lab[./]spikes", "lab" + "/spikes")], "docs/report", probes=["hits"], ph=PROBE_HITS_DOTTED)
M("X04", "DELETED_PATHS: the superseded plan directory is gone",
  [('r"(?i:\\bdocs/' + 'plans\\b(?!-))"', 'r"(?!)"')], "docs/report", probes=["hits"])
M("X05", "DELETED_PATHS: the byte-identical proposal copy is gone",
  [('r"(?i:Proposal_Master_Topic14_ECC\\.docx)"', 'r"(?!)"')],
  "docs/report", probes=["hits"], ph=PROBE_HITS_PROPOSAL)
M("X06", "DELETED_PATHS: the per-gate files are gone",
  [('r"(?i:\\bQ\\d-[A-Za-z0-9-]+\\.md)"', 'r"(?!)"')], "docs/report", probes=["hits"], ph=PROBE_HITS_Q)
M("X07", "OLD_PROFILE: the assignment form is gone",
  [('r"(?i:\\bprofile\\s*[:=]\\s*[`\'\\"]?vulnerable\\b)"', 'r"(?!)"')],
  "docs/report", probes=["profile"])
M("X08", "OLD_PROFILE: the yaml-file form is gone",
  [('r"(?i:vulnerable\\.yaml)"', 'r"(?!)"')], "docs/report", probes=["profile"], pp=PROBE_PROFILE_YAML)
M("X09", "OLD_PROFILE: the bare-word form is gone",
  [('r"(?i:\\bprofiles?\\s+[`\'\\"]?vulnerable\\b)"', 'r"(?!)"')],
  "docs/report", probes=["profile"], pp=PROBE_PROFILE_FLAG)
M("X10", "OLD_PROFILE: the reversed word order is gone",
  [('r"(?i:\\bvulnerable\\s+profile\\b)"', 'r"(?!)"')],
  "docs/report", probes=["profile"], pp=PROBE_PROFILE_WORD)
M("X11", "OLD_PROFILE: the profile-list form is gone",
  [('r"(?i:\\bstandard\\s*[,/]\\s*vulnerable\\b)"', 'r"(?!)"')],
  "docs/report", probes=["profile"], pp=PROBE_PROFILE_LIST)
M("X12", "DATED_ARTIFACT drops the `json` extension",
  [(DATED_EXT, r'\.(?i:txt|log|md|jsonl|csv|html|png))"')],
  "docs/report", probes=["dated"], pd=PROBE_DATED_JSON)
M("X13", "VERIFICATION_REF drops the `jsonl` extension",
  [(VERIF_EXT, r'(?:txt|log|json|md|html)')], "docs/report", probes=["verif"], pv=PROBE_VERIF_JSONL)
M("X14", "VERIFICATION_REF drops the `html` extension",
  [(VERIF_EXT, r'(?:txt|log|json|jsonl|md)')], "docs/report", probes=["verif"], pv=PROBE_VERIF_HTML)
M("X15", "VERIFICATION_REF drops the further-suffix group (a `.bak` name is not reported at all)",
  [(VERIF_SUFFIX, '))"')], "docs/report", probes=["verif"], pv=PROBE_VERIF_SUFFIXED)
M("X16", "VERIFICATION_REF drops the lookahead (a longer name is reported under a name nobody wrote)",
  [(VERIF_LOOKAHEAD, '    r"")')], "docs/report", probes=[])
M("X17", "nickname: `before[-1]` -> `before[0]` (the FIRST path instead of the NEAREST one)",
  [(NICKNAME_FALLBACK, "                    log = before[0].group(0) if before else None")],
  "docs/report", probes=["anchor"], pa=PROBE_ANCHOR_NEAREST)
M("X18", "_missing_verification_refs(): a name that restarts at the filesystem root is no longer refused",
  [(VERIF_REFUSAL, '                if ".." in parts:')],
  "docs/report", probes=["verif"], pv=PROBE_VERIF_ABSOLUTE)
M("X19", "_hits(): never scans `evidence/`",
  [(HITS_OPEN, '    found = []\n    for rel, text in (f for f in files if not f[0].startswith("evidence/")):')],
  "evidence", probes=["hits", "profile"])
M("X20", "_missing_verification_refs(): never scans `data/`",
  [('    missing = set()\n' + VERIF_LOOP,
    '    missing = set()\n    for rel, text in (f for f in files if not f[0].startswith("data/")):\n'
    + VERIF_SCAN)],
  "data", probes=["verif"])
M("X21", "_missing_log_sections(): never scans `scripts/`",
  [(SECTIONS_LOOP, '    for rel, text in (f for f in files if not f[0].startswith("scripts/")):\n'
                   '        lines = [line.lstrip("> \\t") for line in text.splitlines()]')],
  "scripts", probes=["anchor"])

# The fifth constant of the anchor rule, in both directions. A wider gap only ADDS reports, so X22 declares
# no probe: nothing the pristine guard reports is silenced by it, and the blank-line pin is the whole of its
# evidence. A narrower gap does silence one shape — the split reference — so X23 declares that probe.
M("X22", "LOG_SECTION_REF: `_GAP` allows two line breaks (a blank line no longer ends the sentence)",
  [(GAP_LINE, r'_GAP = r"[ \t]*(?:\n[ \t]*){0,2}"')], "docs/report", probes=[])
M("X23", "LOG_SECTION_REF: `_GAP` allows no line break at all (a split reference is not seen)",
  [(GAP_LINE, r'_GAP = r"[ \t]*"')], "docs/report", probes=["anchor"], pa=PROBE_ANCHOR_SPLIT)

# The fourteenth wave widened the verification rule (a case-insensitive prefix, one line break, a
# directory-shaped reference), made a date-stamped name resolve at the prefix it is written with, widened the
# extension set, added the quoted-key shape of the old profile and the numeric-claim rule. One mutation per
# new branch, each with the probe that branch is the only one to see — and each with a pin in the guard, so
# that dropping the branch reads as `caught-by-pin` instead of an escape.
M("Y01", "OLD_PROFILE: the quoted-key form is gone",
  [(QUOTED_KEY_ALT, 'r"(?!)"')],
  "docs/report", probes=["profile"], pp=PROBE_PROFILE_JSON)
M("Y02", "VERIFICATION_REF: the prefix is case-sensitive again",
  [(VERIF_PREFIX, r'docs/report/verification/(?:\n[ \t]*)?((?:[A-Za-z0-9._-]|/(?:\n[ \t]*)?)+')],
  "docs/report", probes=["verif"], pv=PROBE_VERIF_UPPER)
M("Y03", "VERIFICATION_REF: no line break after the prefix (a split reference is not seen)",
  [(VERIF_PREFIX, r'(?i:docs/report/verification/)((?:[A-Za-z0-9._-]|/(?:\n[ \t]*)?)+')],
  "docs/report", probes=["verif"], pv=PROBE_VERIF_SPLIT_PREFIX)
M("Y04", "VERIFICATION_REF: no line break after a `/` inside the name",
  [(VERIF_NAME, r'((?:[A-Za-z0-9._-]|/)+\.')],
  "docs/report", probes=["verif"], pv=PROBE_VERIF_SPLIT_SLASH)
M("Y05", "_missing_verification_refs(): the directory-shaped rule is gone",
  [(VERIF_RULES, '        for rx, is_dir in ((VERIFICATION_REF, False),):')],
  "docs/report", probes=["verif"], pv=PROBE_VERIF_DIR)
M("Y06", "_missing_dated_names(): a prefixed name falls back to the bare-name rule",
  [(DATED_RESOLVE, '        if name not in known:')],
  "docs/report", probes=["dated"], pd=PROBE_DATED_PREFIXED)
M("Y07", "_missing_dated_names(): a prefixed name no longer resolves from the directory that writes it",
  [(DATED_RESOLVE, '        if not (REPO_ROOT / prefix / name).is_file():')],
  "docs/report", probes=[])
M("Y08", "DATED_ARTIFACT drops the `csv` extension",
  [(DATED_EXT, r'\.(?i:txt|log|json|md|jsonl|html|png))"')],
  "docs/report", probes=["dated"], pd=PROBE_DATED_CSV)
M("Y09", "DATED_ARTIFACT: the extension is case-sensitive again",
  [(DATED_EXT, r'\.(?:txt|log|json|md|jsonl|csv|html|png))"')],
  "docs/report", probes=["dated"], pd=PROBE_DATED_UPPER)
M("Y10", "_wrong_mutation_claims(): the numeric-claim rule reports nothing",
  [(CLAIM_RETURN, "    return []")],
  "docs/report", probes=["claim"])
M("Y11", "_harness_shape(): counts no mutation at all",
  [(CLAIM_COUNT, "        mutations += 0")],
  "docs/report", probes=["claim"])
M("Y12", "_wrong_mutation_claims(): the directory count is not compared",
  [(CLAIM_DIRS, "            if False:")],
  "docs/report", probes=["claim"], pc=_claim_probe(wrong_pdirs=True))
M("Y13", "_wrong_mutation_claims(): closed records are no longer exempt",
  [(CLAIM_EXEMPT, "        if False:")],
  "docs/report", probes=[])
M("Y14", "_missing_verification_refs(): the file rule no longer takes precedence over the directory rule",
  [(VERIF_FILE_BEFORE_DIR, "                if False:")],
  "docs/report", probes=[])
M("Y15", "_missing_verification_refs(): a directory reference that climbs out is checked again",
  [(VERIF_DIR_DOTDOT, "                if False:")],
  "docs/report", probes=[])

# --------------------------------------------------------------------------------------------- engine
def sha():
    return hashlib.sha256(GUARD.read_bytes()).hexdigest()


_SUMMARY_FAILED = re.compile(r"^FAILED (\S+)", re.M)
_SUMMARY_ERROR = re.compile(r"^ERROR (\S+)", re.M)
_BLOCK_HEAD = re.compile(r"^_{3,} (\S+) _{3,}\s*$")
#: A frame header (`path.py:12: in test_x`) or the location line pytest ends a block with.
_FRAME_FILE = re.compile(r"^(?:E[ \t]+)?([^\s:]+\.py):\d+: ")


def _traceback_blocks(out):
    """`{node id: every line of its traceback block}` — pytest prints one block per failed test.

    The block head carries only the test NAME, so two tests of the same name in two files used to share one
    block and the AssertionError could be attributed to the wrong test (14B-145). The file of the failing
    frame is read out of the block and the block is keyed by `file::name`, which is what the summary line
    (`FAILED path::name`) carries; a block whose file cannot be read stays keyed by the bare name.
    """
    blocks, cur = [], None
    for line in out.splitlines():
        head = _BLOCK_HEAD.match(line)
        if head:
            cur = {"name": head.group(1), "lines": [], "files": []}
            blocks.append(cur)
            continue
        if cur is None:
            continue
        cur["lines"].append(line)
        m = _FRAME_FILE.match(line)
        if m:
            path = m.group(1)
            if path.startswith(MOUNT + "/"):
                path = path[len(MOUNT) + 1:]
            cur["files"].append(path)
    keyed = {}
    for b in blocks:
        # the frame of the test itself is the outermost one, and the only one that can be one of the files
        # under test when a helper in another module asserts
        own = [p for p in b["files"] if p in PATHS]
        keyed[f"{own[0]}::{b['name']}" if own else b["name"]] = b["lines"]
        keyed.setdefault(b["name"], b["lines"])
    return keyed


def _pin_text(lines):
    """The line of a traceback block that names the pin that caught an edit.

    pytest prints an `AssertionError` on an `E` line only for an assertion that carries a message; for a bare
    `assert a == b` the word stands on the frame location line at the end of the block, so the old extraction
    reported an empty pin for every such test (the profile rule was the one that showed it). The `E assert …`
    line is the useful one in both cases; the location line is the last resort.
    """
    for l in lines:
        if l.startswith("E ") and "AssertionError" in l:
            return l.strip()
    for l in lines:
        if l.startswith("E ") and " assert " in l:
            return l.strip()
    return next((l.strip() for l in lines if "AssertionError" in l and ".py:" in l), "")


def run():
    p = subprocess.run(
        [*DOCKER, "run", "--rm", "--init", "--user", OWNER, "-v", f"{ROOT}:{MOUNT}", "-w", MOUNT, IMAGE,
         "pytest", "-q", "-p", "no:cacheprovider", *PATHS],
        capture_output=True, text=True, cwd=str(ROOT))
    out = p.stdout + p.stderr
    tail = [l for l in out.splitlines() if re.search(r"\b(passed|failed|error)\b", l)]
    summary = tail[-1] if tail else (out.strip().splitlines()[-1] if out.strip() else "")
    blocks = _traceback_blocks(out)
    failed = sorted(set(_SUMMARY_FAILED.findall(out)))
    errors = sorted(set(_SUMMARY_ERROR.findall(out)))
    # pytest names the block after the test function and the file its failing frame sits in; the summary line
    # carries the whole node id. Fall back to the bare name for a block whose file could not be read.
    asserts = {}
    for f in failed:
        for key in (f, f.split("[")[0], f.rsplit("::", 1)[-1].split("[")[0]):
            if key in blocks:
                asserts[f] = blocks[key]
                break
        else:
            asserts[f] = []
    # the assertion each failed test ended on, so a report can name the pin that caught an edit
    pins = {f: _pin_text(lines) for f, lines in asserts.items()}
    return {"exit": p.returncode, "summary": summary.strip(), "failed": failed, "errors": errors,
            "asserts": asserts, "pins": pins}


def apply_mutation(src, m):
    for old, new in m["edits"]:
        if src.count(old) != 1:
            raise SystemExit(f"{m['id']}: pattern occurs {src.count(old)} times: {old[:70]!r}")
        src = src.replace(old, new)
    compile(src, "guard", "exec")  # a mutation that does not compile never reaches the disk
    GUARD.write_text(src, encoding="utf-8")


def is_assertion_red(rec, expect_test=None, collateral=(), preexisting=()):
    """True when a run is red because an assertion **of the guard itself** newly failed.

    `preexisting` names the tests the pristine baseline already failed: only the failures that are new in
    this run count, so a tree that is red before any edit can no longer be read as "the edit was caught".
    Any other red run — docker missing, an image that will not start, a collection error, a failure in another
    test file — is not evidence that the edit was caught, so it is reported as `broken` instead of being
    counted as a catch (the tenth review wave found that this made a broken environment look like "0 escapes").
    The assertion is read from the traceback of `expect_test` — the test the planted rule lives in — and not
    from the first `E` line of the whole output, so another guard test failing cannot stand in for it (the
    eleventh wave's NIT-1). `collateral` names the tests a planted probe is allowed to break besides the
    guard (see `COLLATERAL`); every other new failure still makes the run `broken`.
    """
    if rec["exit"] == 0 or rec["errors"]:
        return False
    failed = [f for f in rec["failed"] if f not in preexisting]
    if not failed:
        return False
    allowed = (GUARD_TEST + "::",) + tuple(f"{c}::" for c in collateral)
    if not all(f.startswith(allowed) for f in failed):
        return False
    expected = () if expect_test is None else ((expect_test,) if isinstance(expect_test, str) else tuple(expect_test))
    if expected and not any(t in failed for t in expected):
        return False
    targets = [t for t in expected if t in failed] or [f for f in failed if f.startswith(GUARD_TEST + "::")]
    return any("AssertionError" in "\n".join(rec["asserts"].get(t, ())) for t in targets)


def red_elsewhere(rec, preexisting=()):
    """True when a red run's new failures are all guard assertions, whatever test they sit in.

    `verdict()` uses it to tell a run that was caught by a pin of a rule the mutation DECLARES from one that
    was caught by an unrelated pin (14B-95): in the second case the declared rule was never probed, so the
    edit must not be reported as `caught-by-pin`.
    """
    if rec["exit"] == 0 or rec["errors"]:
        return False
    failed = [f for f in rec["failed"] if f not in preexisting]
    if not failed or not all(f.startswith(GUARD_TEST + "::") for f in failed):
        return False
    return any("AssertionError" in "\n".join(rec["asserts"].get(f, ())) for f in failed)


def state(rec, expect_test=None, collateral=(), preexisting=()):
    """`green` | `red` (a newly failing assertion of the guard) | `unrelated` | `broken`.

    `unrelated` is a red run whose every failure was already failing in the pristine baseline: the edit was
    not caught, the tree simply is not healthy — that verdict is never a catch. `broken` is a red run that
    proves nothing at all (an ERROR, no parsed failure, or a new failure outside the guard and its declared
    collateral).
    """
    if rec["exit"] == 0:
        return "green"
    if rec["errors"] or not rec["failed"]:
        return "broken"
    if is_assertion_red(rec, expect_test, collateral, preexisting):
        return "red"
    return "unrelated" if all(f in preexisting for f in rec["failed"]) else "broken"


def verdict(rec, pdir="", preexisting=()):
    """The one word a mutation is reported with, from its clean run and the probes it declared."""
    expected = tuple(dict.fromkeys(RULE_TEST[r] for r in rec["declared"]))
    clean = state(rec["clean"], expect_test=expected or None, preexisting=preexisting)
    if clean == "broken" and red_elsewhere(rec["clean"], preexisting):
        # the edit WAS caught, but by a pin of a rule the mutation does not declare: the declared rule was
        # never probed, so this is not evidence that it is protected (14B-95)
        return "caught-by-unrelated-pin"
    if clean == "broken":
        return "BROKEN"
    if clean == "unrelated":
        return "unresolved-red-baseline"
    if clean == "red":
        return "caught-by-pin"
    # A green clean run means every declared probe WAS run, so there is nothing to check here: `main()`
    # plants one probe per declared rule exactly when `clean["exit"] == 0`, which is the same condition
    # `state()` calls green, and every other clean verdict (`broken` / `unrelated` / `red`) has already
    # returned above. The "a probe the engine skipped is a hole in the measurement" branch that used to
    # stand here could therefore never be reached.
    collateral = COLLATERAL.get(pdir, ())
    states = {rule: state(p, RULE_TEST[rule], collateral, preexisting) for rule, p in rec["probes"].items()}
    if any(s == "green" for s in states.values()):
        return "ESCAPE"
    if any(s != "red" for s in states.values()):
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

    dirty = subprocess.run(["git", "status", "--porcelain"], cwd=str(ROOT), capture_output=True, text=True)
    if dirty.returncode != 0:
        raise SystemExit(f"git status failed ({dirty.returncode}): {dirty.stderr.strip()}")
    if dirty.stdout.strip() and not args.allow_dirty:
        raise SystemExit("the tree is dirty; commit first or pass --allow-dirty\n" + dirty.stdout)
    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=str(ROOT), capture_output=True, text=True)
    if head.returncode != 0:
        raise SystemExit(f"git rev-parse failed ({head.returncode}): {head.stderr.strip()}")

    args.workdir.mkdir(parents=True, exist_ok=True)
    backup = args.workdir / "guard-backup.py"
    shutil.copy2(GUARD, backup)
    src = backup.read_text(encoding="utf-8")
    expect_sha = hashlib.sha256(backup.read_bytes()).hexdigest()
    planted = []
    created_dirs = []
    results = []
    finished = False

    def plant(dirrel, name, content):
        f = ROOT / dirrel / name
        missing = []
        d = f.parent
        while not d.exists():
            missing.append(d)
            d = d.parent
        f.parent.mkdir(parents=True, exist_ok=True)
        created_dirs.extend(missing)  # deepest first; unplant() takes them away again (14B-144)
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
        for d in created_dirs:
            try:
                d.rmdir()  # only succeeds while the directory is still empty
            except OSError:
                pass
        created_dirs.clear()

    def restore():
        shutil.copy2(backup, GUARD)
        assert sha() == expect_sha, f"restore failed, sha={sha()}"

    print(f"=== tree {head.stdout.strip()} ===\n{expect_sha}  {GUARD_TEST}")
    ctrl, exit_code = [], 0
    try:
        # The pristine baseline: the five-file subset on the unmutated guard. Every later run is read against
        # it — a run is "red because of the edit" only when a test that was green here fails.
        baseline = run()
        preexisting = frozenset(baseline["failed"])
        results.append({"id": "BASELINE", "desc": "pristine guard", "clean": baseline, "probes": {},
                        "declared": [], "verdict": "green" if baseline["exit"] == 0 else "RED-BASELINE"})
        print(f"baseline -> exit={baseline['exit']} {baseline['summary']}")
        if baseline["exit"] != 0:
            print(f"baseline is NOT green; already failing: {sorted(preexisting)}")
            exit_code = 1

        if not args.ids:
            # Every control is the pristine guard with one probe planted: the default probe of every rule in
            # every directory a mutation targets, plus every distinct probe the mutation table declares (planted
            # where its mutation plants it). A probe the unmutated guard does not report is a broken probe,
            # not a pass.
            entries, seen = [], set()
            for d in sorted({m["pdir"] for m in MUTS}):
                for rule in ALL_RULES:
                    entries.append((CONTROL_PDIR.get(rule, d), rule, _default_probe(rule), "matrix"))
            for m in MUTS:
                for rule in m["probes"]:
                    entries.append((m["pdir"], rule, m[PROBE_KEY[rule]], m["id"]))
            for d, rule, content, label in entries:
                if (d, rule, content) in seen:
                    continue
                seen.add((d, rule, content))
                f = plant(d, PROBE_NAME, content)
                r = run()
                unplant([f])
                r["red"] = state(r, RULE_TEST[rule], COLLATERAL.get(d, ()), preexisting) == "red"
                ctrl.append({"pdir": d, "rule": rule, "label": label, "run": r})
                print(f"control {label:6s} {d:32s} {rule:8s} exit={r['exit']} red={r['red']} {r['summary']}")
            results.append({"id": "CONTROL", "desc": "unmutated guard", "clean": None, "probes": ctrl})

        for m in MUTS:
            if args.ids and m["id"] not in args.ids:
                continue
            restore()
            apply_mutation(src, m)
            clean = run()
            probes = {}
            if clean["exit"] == 0:
                for rule in m["probes"]:
                    f = plant(m["pdir"], PROBE_NAME, m[PROBE_KEY[rule]])
                    probes[rule] = run()
                    unplant([f])
            rec = {"id": m["id"], "desc": m["desc"], "pdir": m["pdir"], "clean": clean,
                   "probes": probes, "declared": m["probes"],
                   "verdict": verdict({"clean": clean, "probes": probes, "declared": m["probes"]},
                                      m["pdir"], preexisting)}
            results.append(rec)
            print(f"{m['id']}: {m['desc']}  [{rec['verdict']}]")
            print(f"   clean  -> exit={clean['exit']} {clean['summary']}")
            for f in clean["failed"]:
                if f not in preexisting:
                    print(f"   pin    -> {f.rsplit('::', 1)[-1]}: {clean['pins'][f][:160]}")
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
        ran = sum(1 for r in results if r["id"] not in ("CONTROL", "BASELINE"))
        escapes = [r["id"] for r in results if r.get("verdict") == "ESCAPE"]
        broken = [r["id"] for r in results if r.get("verdict") == "BROKEN"]
        unresolved = [r["id"] for r in results if r.get("verdict") == "unresolved-red-baseline"]
        silent = [r["id"] for r in results if r.get("verdict") == "undetected-but-silent"]
        unrelated_pin = [r["id"] for r in results if r.get("verdict") == "caught-by-unrelated-pin"]
        if not finished or ran != expected:
            print(f"INCOMPLETE: {ran} of {expected} mutations ran — this run proves nothing")
            exit_code = 1
        print(f"mutations: {ran}  escapes: {len(escapes)} {escapes}  broken: {len(broken)} {broken}")
        print(f"unresolved (red baseline): {len(unresolved)} {unresolved}")
        # `escapes: 0` alone reads as "nothing got through", which it does not say: an edit whose clean run
        # stayed green and whose every probe still went red is `undetected-but-silent`, not an escape. It is
        # not a failure (the exit code stays 0), so it is named here instead of being left to be inferred.
        print(f"undetected-but-silent: {len(silent)} {silent}")
        # A mutation whose clean run is red only in a guard test it does not declare was never probed for the
        # rule it declares: it is named here and it fails the run, because `caught-by-pin` would claim a
        # measurement that was not made.
        print(f"caught-by-unrelated-pin: {len(unrelated_pin)} {unrelated_pin}")
        if any(r.get("verdict") == "RED-BASELINE" for r in results):
            print("RED BASELINE: the mutations listed above were never measured — their clean run shows no "
                  "new failure and no probe was planted. Commit a tree whose guard subset is green and run "
                  "again.")
        if args.ids:
            print("controls: SKIPPED (subset run — not evidence that the tree is healthy)")
        else:
            not_red = [f"{c['label']}:{c['pdir']}/{c['rule']}" for c in ctrl if not c["run"]["red"]]
            print(f"controls: {len(ctrl)}  not red: {len(not_red)} {not_red}")
            if not_red:
                exit_code = 1
        if escapes or broken or unresolved or unrelated_pin:
            exit_code = 1
    sys.exit(exit_code)


if __name__ == "__main__":
    main()
