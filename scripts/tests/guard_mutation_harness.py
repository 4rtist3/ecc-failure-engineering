#!/usr/bin/env python3
"""Adversarial mutation harness for the dangling-reference guard (`lab/tests/test_no_dangling_refs.py`).

Every mutation is a one-line edit of the guard, applied to the real repository, run through the five-file
report-guard subset inside `ecclab/lab`, and reverted. The ninth review wave measured, in a read-only
review copy that is not committed here, the shape this harness exists to keep at zero: 17 of 31
one-line edits silenced a rule while the suite stayed green.

Per mutation it measures two things:

* `clean` — the mutated guard with nothing planted. Red means a pin already catches the edit: a value pin
  on the filters, the read-walk coverage pin, or a synthetic two-file pin on a rule.
* `hits` / `verif` / `dated` / `profile` — only when `clean` is green: one probe per rule, planted on
  line 5 of a file in the directory the mutation targets (so an edit that reads only the first three
  lines, only the first file, or only files outside `docs/` really does silence something).

ESCAPE is the only bad verdict: `clean` green **and** at least one probe green. `undetected-but-silent`
means the edit only weakens a pin and every rule still fires.

Run on a clean tree, from anywhere:

    python3 scripts/tests/guard_mutation_harness.py              # controls, then all 34 mutations
    python3 scripts/tests/guard_mutation_harness.py M01 M22      # a subset; controls are skipped
    python3 scripts/tests/guard_mutation_harness.py --allow-dirty --ids M01   # pre-commit smoke run

The probe strings are assembled at run time on purpose: this file is itself scanned by the guard, so a
literal deleted path, verification-log path, date-stamped artifact name or old-profile assignment in it
would turn the committed tree red — exactly the rules the probes exercise.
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

# --------------------------------------------------------------------------------------------- probes
# The violation sits on line 5 so that "only the first three lines" is a real mutation.
FILLER = "1\n2\n3\n4\n"
_DELETED_PATH = "docs/" + "plans" + "/old.md"
_VERIF_PATH = "docs/report/" + "verification" + "/zz-nope.txt"
_VERIF_FINAL = "docs/report/" + "verification" + "/final-zz-nope.txt"
_DATED_TXT = "zz-probe-" + "2026-12-19" + ".txt"
_DATED_LOG = "zz-probe-" + "2026-12-19" + ".log"
_RUNS_ONLY = "zz-runsonly-" + "2026-12-19" + ".txt"
_OLD_PROFILE_ASSIGNMENT = "PROFILE=" + "vulnerable"

PROBE_HITS = FILLER + "xem " + _DELETED_PATH
PROBE_VERIF = FILLER + "xem " + _VERIF_PATH
PROBE_DATED = FILLER + "xem `" + _DATED_TXT + "`"
PROBE_PROFILE = FILLER + _OLD_PROFILE_ASSIGNMENT

# ------------------------------------------------------------------------------------------ mutations
MUTS = []


def M(mid, desc, edits, pdir, pv=None, pd=None, ph=None, pp=None, extra=None):
    MUTS.append(dict(id=mid, desc=desc, edits=edits, pdir=pdir,
                     pv=pv or PROBE_VERIF, pd=pd or PROBE_DATED,
                     ph=ph or PROBE_HITS, pp=pp or PROBE_PROFILE, extra=extra))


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
M("M13", "VERIFICATION_REF never matches a `final-*` name",
  [('VERIFICATION_REF = re.compile(r"docs/report/verification/([A-Za-z0-9._-]+\\.(?:txt|log|json|md))")',
    'VERIFICATION_REF = re.compile(r"docs/report/verification/((?!final-)[A-Za-z0-9._-]+\\.(?:txt|log|json|md))")')],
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
  "docs/report", pd=FILLER + "xem `" + _RUNS_ONLY + "`", extra=("runs/" + _RUNS_ONLY, "decoy\n"))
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
  "docs/report", extra=("contracts/lib/zz-decoy.txt", "decoy\n"))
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


# --------------------------------------------------------------------------------------------- engine
def sha():
    return hashlib.sha256(GUARD.read_bytes()).hexdigest()


def run():
    p = subprocess.run(
        [*DOCKER, "run", "--rm", "--init", "--user", OWNER, "-v", f"{ROOT}:/w", "-w", "/w", IMAGE,
         "pytest", "-q", "-p", "no:cacheprovider", *PATHS],
        capture_output=True, text=True, cwd=str(ROOT))
    out = p.stdout + p.stderr
    tail = [l for l in out.splitlines() if re.search(r"\b(passed|failed)\b", l)]
    summary = tail[-1] if tail else (out.strip().splitlines()[-1] if out.strip() else "")
    first_assert = ""
    m = re.search(r"^(E\s+AssertionError.*)$", out, re.M) or re.search(r"^(E\s+\w*(?:Error|Exception).*)$", out, re.M)
    if m:
        first_assert = m.group(1)[:200]
    return {"exit": p.returncode, "summary": summary.strip(),
            "failed": sorted(set(re.findall(r"FAILED (\S+)", out))), "first_assert": first_assert}


def apply_mutation(src, m):
    for old, new in m["edits"]:
        if src.count(old) != 1:
            raise SystemExit(f"{m['id']}: pattern occurs {src.count(old)} times: {old[:70]!r}")
        src = src.replace(old, new)
    GUARD.write_text(src, encoding="utf-8")
    compile(src, "guard", "exec")


def verdict(rec):
    if rec["clean"]["exit"] != 0:
        return "caught-by-pin"
    return "ESCAPE" if any(p["exit"] == 0 for p in rec["probes"].values()) else "undetected-but-silent"


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("ids", nargs="*", help="mutation ids to run (default: all, after the controls)")
    ap.add_argument("--allow-dirty", action="store_true", help="run on a tree with uncommitted changes")
    ap.add_argument("--workdir", type=pathlib.Path, default=pathlib.Path(tempfile.gettempdir()) / "ecc-guard-mutation")
    args = ap.parse_args()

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

    print(f"=== tree {head} ===\n{expect_sha}  lab/tests/test_no_dangling_refs.py")
    try:
        if not args.ids:
            ctrl = {}
            for d in sorted({m["pdir"] for m in MUTS}):
                ctrl[d] = {}
                for rule, content in (("hits", PROBE_HITS), ("verif", PROBE_VERIF),
                                      ("dated", PROBE_DATED), ("profile", PROBE_PROFILE)):
                    f = plant(d, PROBE_NAME, content)
                    r = run()
                    unplant([f])
                    ctrl[d][rule] = r
                    print(f"control {d:32s} {rule:8s} exit={r['exit']} {r['summary']}")
            results.append({"id": "CONTROL", "desc": "unmutated guard", "clean": None, "probes": ctrl})

        for m in MUTS:
            if args.ids and m["id"] not in args.ids:
                continue
            restore()
            apply_mutation(src, m)
            clean = run()
            probes, extra = {}, []
            if m.get("extra"):
                p = ROOT / m["extra"][0]
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(m["extra"][1], encoding="utf-8")
                planted.append(p)
                extra.append(p)
            if clean["exit"] == 0:
                for rule, content in (("hits", m["ph"]), ("verif", m["pv"]),
                                      ("dated", m["pd"]), ("profile", m["pp"])):
                    f = plant(m["pdir"], PROBE_NAME, content)
                    probes[rule] = run()
                    unplant([f])
            unplant(extra)
            rec = {"id": m["id"], "desc": m["desc"], "pdir": m["pdir"], "clean": clean,
                   "probes": probes, "verdict": verdict({"clean": clean, "probes": probes})}
            results.append(rec)
            print(f"{m['id']}: {m['desc']}  [{rec['verdict']}]")
            print(f"   clean  -> exit={clean['exit']} {clean['summary']}")
            if clean["first_assert"]:
                print(f"   assert -> {clean['first_assert']}")
            for k, v in probes.items():
                print(f"   {k:8s}-> exit={v['exit']} {v['summary']}")
            sys.stdout.flush()
    finally:
        unplant(list(planted))
        restore()
        (args.workdir / "results.json").write_text(json.dumps(results, indent=1, ensure_ascii=False),
                                                   encoding="utf-8")
        print("RESTORED sha:", sha(), "expected:", expect_sha)
        escapes = [r["id"] for r in results if r.get("verdict") == "ESCAPE"]
        print(f"mutations: {sum(1 for r in results if r['id'] != 'CONTROL')}  escapes: {len(escapes)} {escapes}")


if __name__ == "__main__":
    main()
