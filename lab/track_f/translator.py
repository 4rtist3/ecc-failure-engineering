"""Track F F06: leak translator + HNP gate, threaded end-to-end on synthetic data.

The timing channel is tied to the key recovery, not merely followed by a fresh HNP run:
each synthetic ECDSA signature is generated with its nonce's top bit equal to a secret class bit,
and the timing probe leaks that bit. The attacker (1) predicts each nonce's MSB from timing,
(2) VALIDATES on a holdout that the prediction matches the truth MSB before trusting it as a
`nonce_msb` leak, and (3) selects the signatures predicted to have a zero top band and feeds ONLY
those (the biased subset) to the M6 HNP lattice. An unverified or inverse-k leak never opens the
gate. Everything here is SYNTHETIC: the timing signal is a calibrated branch, not a real CVE.
"""

import random

from lab.common.curves import Curve
from lab.common.ec import mul
from lab.common.ecdsa import sign
from lab.common.hashing import message_hash
from lab.track_e.hnp import recover_msb
from lab.track_f.threshold import VALIDATION_THRESHOLD, unlabeled_threshold

#: same fitter, same name as before: the threshold is defined once in lab/track_f/threshold.py.
_unlabeled_threshold = unlabeled_threshold


def _msg_hash(c: Curve, i: int) -> int:
    return message_hash(f"track-f-sig-{i}".encode(), c.n)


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
            try:
                r, s = sign(c, d, h, k)
            except ValueError:
                continue  # degenerate nonce (r == 0 / s == 0 / k·G at infinity): draw another one
            break
        sigs.append((h, r, s))
    return d, Q, sigs


def identify_leak(traces: list[dict], truth_bits: str, claimed_quantity: str = "nonce_msb") -> dict:
    """Fit a timing threshold on the first half WITHOUT labels, then validate on the held-out half
    against the truth MSB bits. The leak hypothesis fixes the direction (slower trace => bit 1);
    the direction is never picked from ground-truth labels."""
    rows = [(i, t) for i, t in enumerate(traces) if not t.get("error")]
    if len(rows) < 4:
        return {"quantity": "unverified", "validated": False, "holdout_accuracy": 0.0}
    half = len(rows) // 2
    train = [t["ns"] for _, t in rows[:half]]
    holdout = rows[half:]
    thr = _unlabeled_threshold(train)
    correct = sum((int(t["ns"] >= thr) == int(truth_bits[i] == "1"))
                  for i, t in holdout)
    acc = correct / max(1, len(holdout))
    validated = acc >= VALIDATION_THRESHOLD
    return {
        "quantity": claimed_quantity if validated else "unverified",
        "validated": validated,
        "holdout_accuracy": acc,
        "threshold_ns": thr,
        "direction": "ns>=threshold => bit=1",
        "n_train": half,
        "n_holdout": len(holdout),
    }


def _predict_msb(traces: list[dict], threshold_ns: float) -> list[int]:
    """Classify each trace from its timing alone — no ground-truth `bit` label is consulted."""
    return [int(t.get("ns", 0.0) >= threshold_ns) for t in traces]


def to_constraint_and_recover(c: Curve, leak: dict, *, traces=None, truth_bits=None,
                              zero_msb_bits: int = 8, budget: float = 60, seed: int = 1) -> dict:
    """Open the gate ONLY for a validated nonce_msb leak. Then thread timing→key: build paired
    signatures, select those PREDICTED (from timing alone) to be biased, and recover via the HNP
    lattice. `truth_bits` is ground truth used only to construct the synthetic signer and to judge
    the recovered key — never to predict/select signatures. Without traces it stays gated."""
    if (not leak.get("validated") or leak.get("quantity") != "nonce_msb"
            or "threshold_ns" not in leak or traces is None or truth_bits is None):
        return {"gated": True, "stage": "detection_only", "reason": "leak not a validated nonce_msb constraint"}
    d, Q, sigs = paired_signatures(c, truth_bits, zero_msb_bits, seed)
    predicted = _predict_msb(traces, float(leak["threshold_ns"]))
    biased = [sigs[i] for i in range(min(len(sigs), len(predicted))) if predicted[i] == 0]
    found, meta = recover_msb(c, Q, biased, zero_msb_bits=zero_msb_bits)
    return {
        "gated": False, "stage": "key_recovery",
        "key_recovery": "recovered" if found == d else "not_recovered",
        "biased_selected": len(biased), "lattice_dim": meta["lattice_dim"], "timing_threaded": True,
    }
