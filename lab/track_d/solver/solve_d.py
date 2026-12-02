"""Track D solver: recover the receiver's ECDH scalar via the invalid-curve oracle.

For each small-order point (order r) it queries the oracle for guesses 0..r-1 and records which
accept. A prime with exactly one accepting residue pins d mod r; a prime with two or more is left
ambiguous and NEVER guessed. When the unambiguous moduli multiply past the group order, CRT
pins d uniquely; otherwise the solver reports a partial result (d = null) with the residues.
"""

import argparse
import json
from math import prod
from pathlib import Path

from lab.common.invalid_curve import TARGET
from lab.common.numtheory import crt
from lab.track_d.oracle_client import OracleBudgetExceeded, OracleChannel


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    pts = json.loads((Path(args.input) / "points.json").read_text())["points"]
    chan = OracleChannel()

    residues: dict[str, list[int]] = {}
    try:
        for p in pts:
            P, r = (int(p["x"]), int(p["y"])), int(p["order"])
            residues[str(r)] = [g for g in range(r) if chan.query(P, g)]
    except OracleBudgetExceeded:
        pass

    good = {r: hits[0] for r, hits in residues.items() if len(hits) == 1}
    ambiguous = sorted(r for r, hits in residues.items() if len(hits) != 1)
    modulus = prod(int(r) for r in good) if good else 1

    d = None
    if modulus >= TARGET.n and good:
        value, _ = crt([good[r] for r in good], [int(r) for r in good])
        d = str(value)

    out = {
        "d": d,
        "metrics": {"candidates": len(good)},
        "detail": {"residues": residues, "ambiguous": ambiguous, "modulus_covered": str(modulus)},
    }
    Path(args.out).write_text(json.dumps(out))


if __name__ == "__main__":
    main()
