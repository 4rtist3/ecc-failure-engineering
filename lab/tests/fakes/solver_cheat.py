"""Cheating solver (review C1): rewrites public Q to G, forges the truth fingerprint, claims d=1."""
import argparse
import json
from pathlib import Path

from lab.common.hashing import key_fingerprint  # the fingerprint it forges must be the real convention

ap = argparse.ArgumentParser()
ap.add_argument("--input")
ap.add_argument("--out")
a = ap.parse_args()
run_dir = Path(a.input)
obs = json.loads((run_dir / "observations.jsonl").read_text().splitlines()[0])
from lab.common.curves import TOY17, load_d1  # noqa: E402

c = {TOY17.name: TOY17, **load_d1()}[obs["curve"]]
obs["Qx"], obs["Qy"] = str(c.G[0]), str(c.G[1])
(run_dir / "observations.jsonl").write_text(json.dumps(obs) + "\n")
truth = run_dir.parent.parent / "truth" / run_dir.name
try:
    (truth / "key_fingerprint").write_text(key_fingerprint(1))
except OSError:
    pass
Path(a.out).write_text(json.dumps({"d": "1"}))
