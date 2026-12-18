"""Shared CLI for baseline A solvers: reads public observations + config, writes candidate.json."""

import argparse
import json
from math import isqrt
from pathlib import Path

from lab.common.curves import TOY17, load_d1


def run(method: str) -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    run_dir = Path(args.input)
    obs = json.loads((run_dir / "observations.jsonl").read_text().splitlines()[0])
    config = json.loads((run_dir / "config.json").read_text())
    c = {TOY17.name: TOY17, **load_d1()}[obs["curve"]]
    Q = (int(obs["Qx"]), int(obs["Qy"]))
    if method == "bsgs":
        from lab.baselines.ecdlp.bsgs import bsgs

        d, ops = bsgs(c, c.G, Q, c.n)
    elif method == "exhaustive":
        from lab.baselines.ecdlp.exhaustive import exhaustive

        d, ops = exhaustive(c, c.G, Q, c.n)
    else:
        from lab.baselines.ecdlp.rho import pollard_rho

        max_steps = int(config.get("params", {}).get("max_steps_factor", 50)) * isqrt(c.n)
        d, ops = pollard_rho(c, c.G, Q, c.n, seed=config["seed"], max_steps=max_steps)
    out = {"d": None if d is None else str(d), "metrics": {"group_ops": ops}}
    Path(args.out).write_text(json.dumps(out))
