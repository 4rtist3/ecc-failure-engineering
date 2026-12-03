"""Track F F06: leak translator + HNP gate, threaded end-to-end on synthetic data.

The timing channel is tied to the key recovery, not merely followed by a fresh HNP run:
each synthetic ECDSA signature is generated with its nonce's top bit equal to a secret class bit,
and the timing probe leaks that bit. The attacker (1) predicts each nonce's MSB from timing,
(2) VALIDATES on a holdout that the prediction matches the truth MSB before trusting it as a
`nonce_msb` leak, and (3) selects the signatures predicted to have a zero top band and feeds ONLY
those (the biased subset) to the M6 HNP lattice. An unverified or inverse-k leak never opens the
gate. Everything here is SYNTHETIC: the timing signal is a calibrated branch, not a real CVE.
"""

import hashlib
import random
import statistics

from lab.common.curves import Curve
from lab.common.ec import mul
from lab.common.ecdsa import sign
from lab.track_e.hnp import recover_msb

VALIDATION_THRESHOLD = 0.9


def _msg_hash(c: Curve, i: int) -> int:
    e = int.from_bytes(hashlib.sha256(f"track-f-sig-{i}".encode()).digest(), "big")
    return e >> max(0, 256 - c.n.bit_length())


def paired_signatures(c: Curve, msb_bits: str, zero_msb_bits: int, seed: int):
    """Signatures whose nonce top band is zero iff the class bit is 0 (the biased subset)."""
    rng = random.Random(seed)
    d = 1 + rng.randrange(1, c.n - 1)
    Q = mul(c, d, c.G)
    band = 1 << (c.n.bit_length() - zero_msb_bits)  # nonce < band ⟺ top zero_msb_bits are zero
    sigs = []
    for i, ch in enumerate(msb_bits):
        h = _msg_hash(c, i)
        while True:
            k = rng.randrange(1, band) if ch == "0" else rng.randrange(band, c.n)
            r, s = sign(c, d, h, k)
            if r and s:
                break
        sigs.append((h, r, s))
    return d, Q, sigs


def identify_leak(traces: list[dict], truth_bits: str, claimed_quantity: str = "nonce_msb") -> dict:
    """Validate that timing predicts the TRUTH MSB bits on a holdout (not just any label)."""
    rows = [t for t in traces if not t.get("error")]
    half = len(rows) // 2
    thr = statistics.median([r["ns"] for r in rows[:half]])
    hi_is_1 = statistics.median([r["ns"] for r in rows[:half] if r["bit"] == 1] or [thr]) >= thr
    correct = sum(((rows[half + i]["ns"] >= thr) == hi_is_1) == (truth_bits[half + i] == "1")
                  for i in range(len(rows) - half))
    acc = correct / max(1, len(rows) - half)
    validated = acc >= VALIDATION_THRESHOLD
    return {"quantity": claimed_quantity if validated else "unverified", "validated": validated, "holdout_accuracy": acc}


def _predict_msb(traces: list[dict]) -> list[int]:
    thr = statistics.median([t["ns"] for t in traces])
    c0 = statistics.median([t["ns"] for t in traces if t["bit"] == 0] or [thr])
    c1 = statistics.median([t["ns"] for t in traces if t["bit"] == 1] or [thr])
    hi_is_1 = c1 >= c0
    return [int((t["ns"] >= thr) == hi_is_1) for t in traces]


def to_constraint_and_recover(c: Curve, leak: dict, *, traces=None, truth_bits=None,
                              zero_msb_bits: int = 8, budget: float = 60, seed: int = 1) -> dict:
    """Open the gate ONLY for a validated nonce_msb leak. Then thread timing→key: build paired
    signatures, select those PREDICTED (from timing) to be biased, and recover via the HNP lattice.
    Without traces/truth it cannot thread, so it stays gated at detection."""
    if not leak.get("validated") or leak.get("quantity") != "nonce_msb" or traces is None or truth_bits is None:
        return {"gated": True, "stage": "detection_only", "reason": "leak not a validated nonce_msb constraint"}
    d, Q, sigs = paired_signatures(c, truth_bits, zero_msb_bits, seed)
    predicted = _predict_msb(traces)
    biased = [sigs[i] for i in range(min(len(sigs), len(predicted))) if predicted[i] == 0]
    found, meta = recover_msb(c, Q, biased, zero_msb_bits=zero_msb_bits)
    return {
        "gated": False, "stage": "key_recovery",
        "key_recovery": "recovered" if found == d else "not_recovered",
        "biased_selected": len(biased), "lattice_dim": meta["lattice_dim"], "timing_threaded": True,
    }
