import argparse
import json
from pathlib import Path

from lab.common.curves import TOY17
from lab.common.ec import mul

ap = argparse.ArgumentParser()
ap.add_argument("--input")
ap.add_argument("--out")
a = ap.parse_args()
obs = json.loads((Path(a.input) / "observations.jsonl").read_text().splitlines()[0])
Q = (int(obs["Qx"]), int(obs["Qy"]))
d = next(k for k in range(1, TOY17.n) if mul(TOY17, k, TOY17.G) == Q)
Path(a.out).write_text(json.dumps({"d": str(d)}))
