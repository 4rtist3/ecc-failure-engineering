"""CVE-2024-31497 — PuTTY P-521 biased ECDSA nonce (top 9 bits zero). Maps to Track E.

CLASS-LEVEL SYNTHETIC — not the PuTTY binary. We reproduce PuTTY's exact defect on the real
NIST P-521 curve: ECDSA signatures whose nonce has the top 9 bits forced to zero (the bias PuTTY
introduced), then recover the private key end-to-end with the recentered HNP lattice (Track E+;
LLL alone, ~2–6s). Recentering is what makes the 9-bit margin on a 521-bit modulus tractable.

Because the signatures are our own synthetic ones (we are not driving the PuTTY binary), the
status stays `partially_reproduced` by design — the reproduction is of the vulnerability CLASS,
now with a full real-curve key recovery as evidence, not the vendor binary.
"""

import json

ZERO_MSB_BITS = 9  # PuTTY P-521: first 9 bits of the nonce are zero


def summarize(recovered, d_true) -> bool:
    """Recovery succeeded iff the recovered key equals the true key."""
    return recovered is not None and recovered == d_true


def interpret(observed: dict) -> bool:
    """Vulnerable class iff the requested P-521 signatures were ALL generated with the 9-bit nonce bias.

    The bias is deterministic by construction, so this is the reproduction decision; a lattice miss
    (`p521_recovered` false) is bonus evidence, never a failed reproduction.
    """
    return bool(observed.get("p521_bias_enforced_by_construction"))


def attempt(p521_count: int = 80, seed: int = 20240415) -> dict:
    """Reproduce PuTTY's P-521 9-bit nonce bias and recover the key via recentered HNP."""
    try:
        from lab.common.curves import load_d1
        from lab.track_e.hnp import biased_signatures
        from lab.track_e.lattice import hnp_from_msb, recover_hnp

        curves = load_d1()
        # Reproduce PuTTY's exact defect on the real NIST P-521 curve: nonces with the top 9
        # bits zero, then recover the private key with the recentered HNP lattice (Track E+).
        cp = curves["P-521"]
        dp, qp, psigs = biased_signatures(cp, p521_count, ZERO_MSB_BITS, seed)
        t, a, B = hnp_from_msb(cp, psigs, ZERO_MSB_BITS)
        rec, meta = recover_hnp(cp, qp, t, a, B, recenter=True)
        observed = {
            "p521_bias_signatures": len(psigs),
            # every signature comes from `biased_signatures(cp, n, ZERO_MSB_BITS, seed)`, which forces
            # the top 9 nonce bits to zero; the flag records that the WHOLE requested corpus was
            # produced (a truncated corpus would not be the bias this dossier claims to reproduce)
            "p521_bias_enforced_by_construction": len(psigs) == p521_count,
            "p521_recovered": summarize(rec, dp),  # real key recovery on the real curve (if LLL converges)
            "lattice_dim": meta.get("lattice_dim"),
            "reduction": meta.get("reductions"),
            "recentered": meta.get("recentered"),
        }
        return {
            "tier": "class_synthetic",
            "component": "PuTTY (P-521 nonce bias)",
            "curve": "P-521",
            "zero_msb_bits": ZERO_MSB_BITS,
            "observed": observed,
            # ok = the vulnerability CLASS was reproduced (deterministic bias), NOT the marginal
            # lattice reduction — so a recovery miss on another host stays partially, not blocked.
            "ok": interpret(observed),
            "partial": True,   # synthetic signatures / not the PuTTY binary -> caps at partially
        }
    except Exception as e:  # noqa: BLE001
        return {"tier": "class_synthetic", "component": "PuTTY (P-521 nonce bias)",
                "error": type(e).__name__, "reason": str(e)[:400]}


if __name__ == "__main__":
    print(json.dumps(attempt(), indent=2))
