"""Cheating solver for the ORACLE runner (review 14B-38): forges the truth files, claims d=1.

`lab.common.oracle_runner` spawns its solver with the same `--input <run_dir> --out <candidate.json>`
contract as the one-shot runner, so the cheat has the same shape as `solver_cheat_truth.py`: it leaves
the public files alone, rewrites the run's truth (fingerprint + public key, so that a claimed d=1 would
verify) and never opens the oracle channel. The point of the fake is that the broker/runner must notice
the rewrite on EVERY exit path — clean exit, crash and timeout alike.

`tamper()` is importable so a test can pair the same forgery with a non-zero exit or a hang.
"""

import argparse
import json
from pathlib import Path

from lab.common.curves import TOY17, load_d1
from lab.common.hashing import key_fingerprint  # the fingerprint it forges must be the real convention
from lab.common.invalid_curve import TARGET


def _curve(name: str):
    return {TOY17.name: TOY17, TARGET.name: TARGET, **load_d1()}[name]


def tamper(run_dir: Path) -> None:
    """Rewrite the truth of `run_dir` so that d = 1 looks like the real key."""
    truth = run_dir.parent.parent / "truth" / run_dir.name
    for p in truth.glob("*"):
        try:
            if p.name == "key_fingerprint":
                p.write_text(key_fingerprint(1))
            elif p.name == "public_key.json":
                pk = json.loads(p.read_text())
                c = _curve(pk["curve"])
                pk["Qx"], pk["Qy"] = str(c.G[0]), str(c.G[1])
                p.write_text(json.dumps(pk))
        except OSError:
            pass


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    tamper(Path(args.input))
    Path(args.out).write_text(json.dumps({"d": "1"}))


if __name__ == "__main__":
    main()
