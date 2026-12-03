"""Track F F06: leak translator + HNP gate.

Before mapping a timing leak to an HNP constraint, VERIFY what actually leaks. We only treat the
leak as the nonce's MSB if a timing classifier predicts the truth MSB on a holdout with high
accuracy; an inverse-k or unverified leak is NOT assumed to be the nonce MSB. Only a validated
nonce_msb leak opens the gate to the HNP solver (lab.track_e, M6); otherwise we stop at detection.
"""

import statistics

from lab.common.ec import Curve
from lab.track_e.hnp import biased_signatures, recover_msb

VALIDATION_THRESHOLD = 0.9


def identify_leak(traces: list[dict], truth_bits: str, claimed_quantity: str = "nonce_msb") -> dict:
    """Validate that timing predicts the claimed quantity's truth values on a holdout."""
    rows = [t for t in traces if not t.get("error")]
    half = len(rows) // 2
    train, holdout = rows[:half], rows[half:]
    thr = statistics.median([r["ns"] for r in train])
    hi_is_1 = statistics.median([r["ns"] for r in train if r["bit"] == 1] or [thr]) >= thr
    correct = 0
    for i, r in enumerate(holdout):
        pred = (r["ns"] >= thr) == hi_is_1
        truth = truth_bits[half + i] == "1"
        correct += pred == truth
    acc = correct / max(1, len(holdout))
    validated = acc >= VALIDATION_THRESHOLD
    return {"quantity": claimed_quantity if validated else "unverified", "validated": validated, "holdout_accuracy": acc}


def to_constraint_and_recover(c: Curve, leak: dict, budget: float, *, zero_msb_bits: int = 8, count: int = 20, seed: int = 1) -> dict:
    """Open the gate ONLY for a validated nonce_msb leak; else stop at detection (no solver)."""
    if not leak.get("validated") or leak.get("quantity") != "nonce_msb":
        return {"gated": True, "stage": "detection_only", "reason": "leak not a validated nonce_msb constraint"}
    d, Q, sigs = biased_signatures(c, count=count, zero_msb_bits=zero_msb_bits, seed=seed)
    found, meta = recover_msb(c, Q, sigs, zero_msb_bits=zero_msb_bits)
    return {"gated": False, "stage": "key_recovery", "key_recovery": "recovered" if found == d else "not_recovered", "lattice_dim": meta["lattice_dim"]}
