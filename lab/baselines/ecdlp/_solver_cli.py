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
    # Chỉ dòng ĐẦU của observations.jsonl được dùng: target ghi đúng một dòng public_key (xem target.py).
    obs_lines = (run_dir / "observations.jsonl").read_text().splitlines()
    if not obs_lines:
        raise SystemExit(f"{run_dir / 'observations.jsonl'} is empty: expected one public_key line")
    obs = json.loads(obs_lines[0])
    config = json.loads((run_dir / "config.json").read_text())
    curves = {TOY17.name: TOY17, **load_d1()}
    if obs.get("curve") not in curves:
        raise SystemExit(f"unknown curve {obs.get('curve')!r} in observations.jsonl (known: {sorted(curves)})")
    c = curves[obs["curve"]]
    Q = (int(obs["Qx"]), int(obs["Qy"]))
    if method == "bsgs":
        from lab.baselines.ecdlp.bsgs import bsgs

        d, ops = bsgs(c, c.G, Q, c.n)
    elif method == "exhaustive":
        from lab.baselines.ecdlp.exhaustive import exhaustive

        d, ops = exhaustive(c, c.G, Q, c.n)
    else:
        from lab.baselines.ecdlp.rho import pollard_rho

        try:
            factor = int((config.get("params") or {}).get("max_steps_factor", 50))
        except (TypeError, ValueError):
            raise SystemExit("params.max_steps_factor must be an integer")
        if factor < 1:
            raise SystemExit("params.max_steps_factor must be >= 1")
        max_steps = factor * isqrt(c.n)
        d, ops = pollard_rho(c, c.G, Q, c.n, seed=config["seed"], max_steps=max_steps)
    out = {"d": None if d is None else str(d), "metrics": {"group_ops": ops}}
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(out))
