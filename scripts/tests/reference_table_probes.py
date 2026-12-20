#!/usr/bin/env python3
"""Three mutation probes for the §10.7 reference-table check.

`lab/tests/test_thesis.py::test_reference_table_usage_claims_match_the_report` asserts two things about
the regenerated report: a source the table marks "không dùng" must not appear anywhere outside §10.7, and
a source the table says is used must appear in at least one of the sections that row names. Nothing else
checks that check, so these probes break each claim in turn, require the test to go red, and restore the
prose byte for byte:

  P1  a row marked "không dùng" is rewritten to claim a section   -> the token is absent, so it must be red
  P2  a used row is re-pointed at a section that never names it   -> the claim is false, so it must be red
  P3  the token of a "không dùng" row is planted in the body      -> the absence claim is false, so it must be red

Run on a clean tree, from anywhere:

    python3 scripts/tests/reference_table_probes.py

A probe only counts as red when `test_reference_table_usage_claims_match_the_report` itself failed with an
assertion that names the token the probe broke; any other non-zero exit (no docker, a missing image, a
collection error) is reported as NOT RED and makes the script exit non-zero, so a broken environment can no
longer be recorded as "3/3 red".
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
P10 = ROOT / "docs/report/prose/10-phu-luc.md"
P02 = ROOT / "docs/report/prose/02-co-so-ly-thuyet.md"
TEST = "lab/tests/test_thesis.py::test_reference_table_usage_claims_match_the_report"


def _docker_argv() -> list[str]:
    """`docker` when this user can talk to the daemon, else `sudo -n docker`, else `sudo docker`.

    The Makefile exports DOCKER, so `make reference-probes` never reaches the probe. It exists for a direct
    `python3 scripts/tests/reference_table_probes.py` call: the old fixed `sudo -n docker` default reported every
    probe as "NOT RED" on a host whose operator is in the docker group but whose sudo asks for a password.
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

ROW1 = "| [1] | RFC 6090 — McGrew, Igoe, Salter (IETF, 2011) | https://www.rfc-editor.org/rfc/rfc6090 | không dùng |"
ROW8 = ("| [8] | CVE-2015-7940 — NVD (Bouncy Castle) | https://nvd.nist.gov/vuln/detail/CVE-2015-7940 | "
        "bảng đầu chương 6, mục 6.1, 6.2, 10.1 |")
PLANT = "Đối chiếu thêm với RFC 6090 cho phần định nghĩa đường cong."
ANCHOR = "### 2.1 Nhóm điểm trên đường cong elliptic"

PROBES = [
    ("P1", "row [1] marked used (§2.3) although RFC 6090 is nowhere in the body",
     P10, ROW1, ROW1.replace("không dùng", "mục 2.3"), "RFC 6090"),
    ("P2", "row [8] points at §5.1, which never mentions CVE-2015-7940",
     P10, ROW8, ROW8.replace("bảng đầu chương 6, mục 6.1, 6.2, 10.1", "mục 5.1"), "CVE-2015-7940"),
    ("P3", "RFC 6090 planted in the body although row [1] says it is unused",
     P02, ANCHOR, ANCHOR + "\n\n" + PLANT, "RFC 6090"),
]


def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def run():
    p = subprocess.run(
        [*DOCKER, "run", "--rm", "--init", "--user", OWNER, "-v", f"{ROOT}:/w", "-w", "/w", IMAGE,
         "pytest", "-q", "-p", "no:cacheprovider", TEST],
        capture_output=True, text=True, cwd=str(ROOT))
    out = p.stdout + p.stderr
    tail = [l for l in out.splitlines() if re.search(r"\b(passed|failed|error)\b", l)]
    # Only one test is run, so every `E` line of the output belongs to it: the whole block is the assertion
    # message, and a token that sits past the first 220 characters of the first line still counts
    # (11-A NIT-8, 11-B n1).
    block = "\n".join(l for l in out.splitlines() if l.startswith("E "))
    return {"exit": p.returncode, "summary": tail[-1].strip() if tail else "",
            "failed": sorted(set(re.findall(r"^FAILED (\S+)", out, re.M))),
            "errors": sorted(set(re.findall(r"^ERROR (\S+)", out, re.M))),
            "assert": block}


def is_red(r, expect):
    """True when the expected test failed with an assertion that names the token the probe broke."""
    return (r["exit"] != 0 and not r["errors"] and r["failed"] == [TEST]
            and "AssertionError" in r["assert"] and expect in r["assert"])


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--allow-dirty", action="store_true", help="run on a tree with uncommitted changes")
    ap.add_argument("--workdir", type=pathlib.Path,
                    default=pathlib.Path(tempfile.gettempdir()) / "ecc-reference-probes")
    args = ap.parse_args()

    dirty = subprocess.run(["git", "status", "--porcelain"], cwd=str(ROOT), capture_output=True, text=True).stdout
    if dirty.strip() and not args.allow_dirty:
        raise SystemExit("the tree is dirty; commit first or pass --allow-dirty\n" + dirty)

    args.workdir.mkdir(parents=True, exist_ok=True)
    for p in (P10, P02):
        shutil.copy2(p, args.workdir / p.name)
    before = {p: sha(p) for p in (P10, P02)}
    results = []
    exit_code = 0
    try:
        for pid, desc, path, old, new, expect in PROBES:
            text = path.read_text(encoding="utf-8")
            assert text.count(old) == 1, f"{pid}: pattern occurs {text.count(old)} times"
            path.write_text(text.replace(old, new, 1), encoding="utf-8")
            r = run()
            shutil.copy2(args.workdir / path.name, path)
            assert sha(path) == before[path], f"{pid}: restore failed for {path.name}"
            r.update(id=pid, desc=desc, red=is_red(r, expect))
            results.append(r)
            print(f"{pid}: {desc}")
            print(f"   exit={r['exit']} red={r['red']} {r['summary']}")
            line = next((l for l in r["assert"].splitlines() if "AssertionError" in l), "")
            if line:
                print(f"   {line}")
    finally:
        for p in (P10, P02):
            shutil.copy2(args.workdir / p.name, p)
        assert all(sha(p) == before[p] for p in (P10, P02)), "final restore failed"
        (args.workdir / "results.json").write_text(json.dumps(results, indent=1, ensure_ascii=False),
                                                    encoding="utf-8")
        print("RESTORED:", {p.name: sha(p) for p in (P10, P02)})
        red = [r["id"] for r in results if r["red"]]
        not_red = [r["id"] for r in results if not r["red"]]
        print(f"probes: {len(results)}  red: {len(red)} {red}")
        if not_red:
            print(f"NOT RED: {not_red}")
            exit_code = 1
    sys.exit(exit_code)


if __name__ == "__main__":
    main()
