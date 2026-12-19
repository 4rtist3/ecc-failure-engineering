"""Independent key-recovery evaluator: verifies d*G == Q (Q from the target record in truth_dir),
then matches the truth fingerprint.

The solver's claim is never trusted; detail never contains the candidate or true key.
"""

import json
from pathlib import Path

from lab.common.curves import TOY17, load_d1
from lab.common.ec import Curve, mul
from lab.common.hashing import key_fingerprint
from lab.evaluator.types import Evaluation


def _curve(name: str) -> Curve:
    from lab.common.invalid_curve import TARGET

    curves = {TOY17.name: TOY17, TARGET.name: TARGET, **load_d1()}
    return curves[name]


def _public_key(truth_dir: Path) -> tuple[str, tuple[int, int]]:
    """Q as recorded by the target before the solver ran (the public dir is solver-writable)."""
    pk = json.loads((truth_dir / "public_key.json").read_text())
    return pk["curve"], (int(pk["Qx"]), int(pk["Qy"]))


def evaluate_key_recovery(public_dir: Path, truth_dir: Path, cfg) -> Evaluation:
    try:
        curve_name, Q = _public_key(truth_dir)
        c = _curve(curve_name)
    except (OSError, ValueError, KeyError) as exc:
        return Evaluation("inconclusive", False, {"reason": f"bad target public key: {type(exc).__name__}"})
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
    if key_fingerprint(d) != truth:
        return Evaluation("inconclusive", False, {"reason": "truth_mismatch"})
    return Evaluation("recovered", True, {"check": "dG == Q and fingerprint match", "curve": curve_name})
