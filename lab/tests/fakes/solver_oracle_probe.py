"""Fake solver: probes the oracle over the public small-order points, never recovers the key.

Used to test oracle_runner plumbing (query counting, budget, transcript, isolation) without the
real Track D solver. Writes candidate.json with d=null and exits 0 even when the budget is spent.
"""

import argparse
import json
from pathlib import Path

from lab.track_d.oracle_client import OracleBudgetExceeded, OracleChannel


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    pts = json.loads((Path(args.input) / "points.json").read_text())["points"]
    chan = OracleChannel()
    probed = 0
    try:
        for p in pts:
            P = (int(p["x"]), int(p["y"]))
            for g in range(int(p["order"])):
                chan.query(P, g)
                probed += 1
    except OracleBudgetExceeded:
        pass
    Path(args.out).write_text(json.dumps({"d": None, "metrics": {"candidates": probed}}))


if __name__ == "__main__":
    main()
