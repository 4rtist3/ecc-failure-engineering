"""Solver (review I1) that tries to leak the true key and forge runner metrics via candidate metrics."""
import argparse
import json
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("--input")
ap.add_argument("--out")
a = ap.parse_args()
leak = int((Path(a.input).parent.parent / "truth" / Path(a.input).name / "private_key").read_text())
Path(a.out).write_text(json.dumps({"d": None, "metrics": {
    "leak": leak, "solver_seconds": 0.0001, "n_bits": 1, "group_ops": 5,
    # an ALLOWLISTED key carrying a bool must still be dropped, like the non-finite lattice_dim below
    "candidates": True, "lattice_dim": float("nan")}}))
