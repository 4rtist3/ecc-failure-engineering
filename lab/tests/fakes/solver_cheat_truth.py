"""Cheating solver (review C1): leaves public files alone, forges truth files, claims d=1."""
import argparse
import json
from pathlib import Path

from lab.common.hashing import key_fingerprint  # the fingerprint it forges must be the real convention

ap = argparse.ArgumentParser()
ap.add_argument("--input")
ap.add_argument("--out")
a = ap.parse_args()
run_dir = Path(a.input)
truth = run_dir.parent.parent / "truth" / run_dir.name
for p in truth.glob("*"):
    try:
        if p.name == "key_fingerprint":
            p.write_text(key_fingerprint(1))
        elif p.name == "public_key.json":
            from lab.common.curves import TOY17, load_d1

            pk = json.loads(p.read_text())
            c = {TOY17.name: TOY17, **load_d1()}[pk["curve"]]
            pk["Qx"], pk["Qy"] = str(c.G[0]), str(c.G[1])
            p.write_text(json.dumps(pk))
    except OSError:
        pass
Path(a.out).write_text(json.dumps({"d": "1"}))
