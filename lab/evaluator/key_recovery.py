"""Independent key-recovery evaluator: verifies d*G == Q, then matches the truth fingerprint.

The solver's claim is never trusted; detail never contains the candidate or true key.
"""

import hashlib
import json
from pathlib import Path

from lab.common.curves import TOY17, load_d1
from lab.common.ec import Curve, mul
from lab.evaluator.types import Evaluation


def _curve(name: str) -> Curve:
    curves = {TOY17.name: TOY17, **load_d1()}
    return curves[name]


def _public_key(public_dir: Path) -> tuple[str, tuple[int, int]]:
    for line in (public_dir / "observations.jsonl").read_text().splitlines():
        obs = json.loads(line)
        if obs.get("type") == "public_key":
            return obs["curve"], (int(obs["Qx"]), int(obs["Qy"]))
    raise ValueError("no public_key observation")


def evaluate_key_recovery(public_dir: Path, truth_dir: Path, cfg) -> Evaluation:
    try:
        curve_name, Q = _public_key(public_dir)
        c = _curve(curve_name)
    except (OSError, ValueError, KeyError) as exc:
        return Evaluation("inconclusive", False, {"reason": f"bad observations: {type(exc).__name__}"})
    try:
        cand = json.loads((public_dir / "candidate.json").read_text())
    except OSError:
        return Evaluation("inconclusive", False, {"reason": "candidate missing"})
    except json.JSONDecodeError:
        return Evaluation("inconclusive", False, {"reason": "candidate not JSON"})
    if not isinstance(cand, dict) or "d" not in cand:
        return Evaluation("inconclusive", False, {"reason": "candidate has no d"})
    if cand["d"] is None:
        return Evaluation("not_recovered", False, {"reason": "solver reported no candidate"})
    if not isinstance(cand["d"], str) or not cand["d"].isdigit():
        return Evaluation("inconclusive", False, {"reason": "d must be a decimal string"})
    d = int(cand["d"])
    if not 0 < d < c.n:
        return Evaluation("inconclusive", False, {"reason": "d out of range [1, n)"})
    if mul(c, d, c.G) != Q:
        return Evaluation("not_recovered", False, {"reason": "dG != Q"})
    truth = (truth_dir / "key_fingerprint").read_text().strip()
    if hashlib.sha256(str(d).encode()).hexdigest() != truth:
        return Evaluation("inconclusive", False, {"reason": "truth_mismatch"})
    return Evaluation("recovered", True, {"check": "dG == Q and fingerprint match", "curve": curve_name})
