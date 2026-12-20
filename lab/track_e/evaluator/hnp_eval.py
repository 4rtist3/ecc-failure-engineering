"""Track E evaluator (E04): verify dG==Q (Q from truth), match the key fingerprint, and sign a
holdout message with the candidate key, checking it verifies under Q.

What each check discharges:

* `d·G == Q` with `0 < d < n` is the decisive check. On a prime-order curve it holds for the true key
  and for no other scalar, so a candidate that merely fits the training signatures is rejected here.
* The fingerprint comparison is independent of the curve arithmetic: `key_fingerprint(d)` against the
  fingerprint the generator wrote to truth.
* The holdout signature is a redundant end-to-end exercise of sign/verify with the candidate key, NOT
  an independent discriminator: with `Q = d·G`, verifying a signature made by `d` is an algebraic
  identity, so it can never reject a candidate that already passed `d·G == Q`. It can only turn a
  genuine recovery into `inconclusive` when the deterministic holdout nonce is degenerate.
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
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return Evaluation("inconclusive", False, {"reason": f"bad truth: {type(exc).__name__}"})
    try:
        cand = json.loads((public_dir / "candidate.json").read_text())
    except (OSError, json.JSONDecodeError):
        return Evaluation("inconclusive", False, {"reason": "candidate missing/invalid"})
    if not isinstance(cand, dict) or cand.get("d") is None:
        return Evaluation("not_recovered", False, {"reason": "solver reported no candidate"})
    # ASCII digits only: str.isdigit() alone also accepts "²" (which int() rejects) and non-ASCII
    # digits such as "٣" (which int() silently converts).
    if not isinstance(cand["d"], str) or not (cand["d"].isascii() and cand["d"].isdigit()):
        return Evaluation("inconclusive", False, {"reason": "d must be a decimal string"})
    try:
        d = int(cand["d"])
    except ValueError:  # e.g. more digits than CPython converts by default
        return Evaluation("inconclusive", False, {"reason": "d is not a decimal string int() accepts"})
    from lab.common.ec import mul
    if not 0 < d < c.n:
        return Evaluation("inconclusive", False, {"reason": "d out of range"})
    if mul(c, d, c.G) != Q:
        return Evaluation("not_recovered", False, {"reason": "dG != Q"})
    # Holdout self-test (redundant with dG == Q, see the module docstring): sign a fresh message with
    # d and verify it under the public Q.
    z = sha256_int(_HOLDOUT_MSG) % c.n
    try:
        r, s = sign(c, d, z, k=(z * 7 + 1) % c.n or 1)
    except ValueError as exc:  # degenerate holdout nonce: no signature exists to check with
        return Evaluation("inconclusive", False, {"reason": f"degenerate holdout nonce: {exc}"})
    if not verify(c, Q, z, r, s):
        return Evaluation("inconclusive", False, {"reason": "holdout signature failed"})
    try:
        truth_fp = (truth_dir / "key_fingerprint").read_text().strip()
    except OSError as exc:  # the fingerprint is the one truth file read outside the first guard
        return Evaluation("inconclusive", False, {"reason": f"truth fingerprint missing: {type(exc).__name__}"})
    if key_fingerprint(d) != truth_fp:
        return Evaluation("inconclusive", False, {"reason": "truth_mismatch"})
    return Evaluation("recovered", True, {"check": "dG == Q", "holdout": "verified", "curve": c.name})
