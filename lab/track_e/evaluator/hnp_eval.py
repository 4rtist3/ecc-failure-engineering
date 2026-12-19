"""Track E evaluator (E04): verify dG==Q (Q from truth), match the fingerprint, and sign a
holdout message with the candidate key, checking it verifies under Q — so a candidate that
merely fits the training signatures but is not the key cannot pass.
"""

import json
from pathlib import Path

from lab.common.curves import load_d1
from lab.common.ecdsa import sign, verify
from lab.common.hashing import key_fingerprint, sha256_int
from lab.evaluator.types import Evaluation

_HOLDOUT_MSG = b"track-e-holdout-verification-message"


def evaluate_hnp(public_dir: Path, truth_dir: Path, cfg) -> Evaluation:
    try:
        c = load_d1()[cfg.curve]
        pk = json.loads((truth_dir / "public_key.json").read_text())
        Q = (int(pk["Qx"]), int(pk["Qy"]))
    except (OSError, ValueError, KeyError) as exc:
        return Evaluation("inconclusive", False, {"reason": f"bad truth: {type(exc).__name__}"})
    try:
        cand = json.loads((public_dir / "candidate.json").read_text())
    except (OSError, json.JSONDecodeError):
        return Evaluation("inconclusive", False, {"reason": "candidate missing/invalid"})
    if not isinstance(cand, dict) or cand.get("d") is None:
        return Evaluation("not_recovered", False, {"reason": "solver reported no candidate"})
    if not isinstance(cand["d"], str) or not cand["d"].isdigit():
        return Evaluation("inconclusive", False, {"reason": "d must be a decimal string"})
    d = int(cand["d"])
    from lab.common.ec import mul
    if not 0 < d < c.n:
        return Evaluation("inconclusive", False, {"reason": "d out of range"})
    if mul(c, d, c.G) != Q:
        return Evaluation("not_recovered", False, {"reason": "dG != Q"})
    # Holdout cross-check: sign a fresh message with d, verify under the public Q.
    z = sha256_int(_HOLDOUT_MSG) % c.n
    try:
        r, s = sign(c, d, z, k=(z * 7 + 1) % c.n or 1)
    except ValueError as exc:  # degenerate holdout nonce: no signature exists to check with
        return Evaluation("inconclusive", False, {"reason": f"degenerate holdout nonce: {exc}"})
    if not verify(c, Q, z, r, s):
        return Evaluation("inconclusive", False, {"reason": "holdout signature failed"})
    truth_fp = (truth_dir / "key_fingerprint").read_text().strip()
    if key_fingerprint(d) != truth_fp:
        return Evaluation("inconclusive", False, {"reason": "truth_mismatch"})
    return Evaluation("recovered", True, {"check": "dG == Q", "holdout": "verified", "curve": c.name})
