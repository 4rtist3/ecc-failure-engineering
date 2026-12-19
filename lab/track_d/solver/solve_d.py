"""Track D solver: recover the receiver's ECDH scalar via the invalid-curve oracle.

For each small-order point (order r) it queries the oracle for guesses 0..r-1 and records which
accept. An order with exactly one accepting guess pins d mod r; an order with two or more is left
ambiguous and NEVER guessed; an order with none means the receiver rejected the point (it validates
the point before computing d·P). When the pinned moduli multiply past the group order, CRT pins d
uniquely; otherwise the solver reports a partial result (d = null) with the residues.

The order policy (one point per order, pinned / ambiguous / rejected) is shared with the P-256
solver in `lab.track_d.solver.orders`.
"""

import argparse
import json
from math import prod
from pathlib import Path

from lab.common.invalid_curve import TARGET
from lab.common.numtheory import crt
from lab.track_d.oracle_client import OracleChannel
from lab.track_d.solver.orders import classify, collect


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    pts = json.loads((Path(args.input) / "points.json").read_text())["points"]
    chan = OracleChannel()

    residues = collect(chan.query, [((int(p["x"]), int(p["y"])), int(p["order"])) for p in pts])
    good, ambiguous, rejected = classify(residues)
    modulus = prod(good) if good else 1

    d = None
    if modulus >= TARGET.n and good:
        value, _ = crt([good[r] for r in good], [r for r in good])
        d = str(value)

    out = {
        "d": d,
        "metrics": {"candidates": len(good)},
        "detail": {
            "residues": {str(r): hits for r, hits in sorted(residues.items())},
            "ambiguous": ambiguous,
            "rejected": rejected,
            "modulus_covered": str(modulus),
        },
    }
    Path(args.out).write_text(json.dumps(out))


if __name__ == "__main__":
    main()
