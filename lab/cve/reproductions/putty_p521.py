"""CVE-2024-31497 — PuTTY P-521 biased ECDSA nonce (top 9 bits zero). Maps to Track E.

CLASS-LEVEL SYNTHETIC: we reproduce the *failure class*, not the PuTTY binary. Using the real
NIST P-521 curve we generate ECDSA signatures whose nonce top 9 bits are zero (exactly PuTTY's
bias) and recover the private key with the Track E HNP lattice. We do NOT build PuTTY, so this
caps at partially_reproduced.
"""

import json
from pathlib import Path

ZERO_MSB_BITS = 9  # PuTTY P-521: first 9 bits of the nonce are zero


def _p521():
    from lab.common.curves import load_d1
    return load_d1()["P-521"]


def summarize(recovered, d_true) -> bool:
    """Reproduced (class) iff the recovered key equals the true key."""
    return recovered is not None and recovered == d_true


def attempt(count: int = 70, seed: int = 20240415) -> dict:
    """Generate P-521 signatures with PuTTY's 9-bit nonce bias and recover d via HNP."""
    try:
        from lab.track_e.hnp import biased_signatures, recover_msb

        c = _p521()
        d, Q, sigs = biased_signatures(c, count, ZERO_MSB_BITS, seed)
        recovered, meta = recover_msb(c, Q, sigs, ZERO_MSB_BITS)
        ok = summarize(recovered, d)
        return {"tier": "class_synthetic", "component": "PuTTY (P-521 nonce bias)",
                "curve": "P-521", "zero_msb_bits": ZERO_MSB_BITS, "signatures": count,
                "observed": {"recovered": ok, "lattice_dim": meta.get("lattice_dim")},
                "ok": ok, "partial": not ok}
    except Exception as e:  # noqa: BLE001
        return {"tier": "class_synthetic", "component": "PuTTY (P-521 nonce bias)",
                "error": type(e).__name__, "reason": str(e)[:400]}


if __name__ == "__main__":
    print(json.dumps(attempt(), indent=2))
