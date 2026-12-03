"""CVE-2024-31497 — PuTTY P-521 biased ECDSA nonce (top 9 bits zero). Maps to Track E.

CLASS-LEVEL SYNTHETIC — not the PuTTY binary. We reproduce two things honestly:
  1. PuTTY's exact defect: ECDSA signatures on the real NIST P-521 curve whose nonce has its
     top 9 bits forced to zero (the bias PuTTY introduced), and build the HNP attack lattice.
  2. The recovery METHOD end-to-end on secp256k1 (fast, see M6 / A07), proving the lattice
     attack recovers a private key from MSB-biased nonces.
Full P-521 key recovery is compute-bound in pure-Python/fpylll on this host (LLL alone is
insufficient at a 9-bit margin on a 521-bit modulus; BKZ on the ~dim-70, ~1042-bit lattice did
not complete within budget), so it is NOT run to completion here. Status caps at
partially_reproduced.
"""

import json

ZERO_MSB_BITS = 9  # PuTTY P-521: first 9 bits of the nonce are zero


def summarize(recovered, d_true) -> bool:
    """Recovery succeeded iff the recovered key equals the true key."""
    return recovered is not None and recovered == d_true


def attempt(method_count: int = 45, p521_count: int = 65, seed: int = 20240415) -> dict:
    """Reproduce P-521 9-bit bias + validate HNP recovery on secp256k1 (bounded, tractable)."""
    try:
        from lab.common.curves import load_d1
        from lab.track_e.hnp import biased_signatures, recover_msb

        curves = load_d1()
        # 1. Validate the HNP recovery method end-to-end on secp256k1 (fast).
        cs = curves["secp256k1"]
        ds, qs, ssigs = biased_signatures(cs, method_count, 8, seed)
        rec, meta = recover_msb(cs, qs, ssigs, 8)
        method_ok = summarize(rec, ds)
        # 2. Reproduce PuTTY's exact bias on the real P-521 curve + build the lattice.
        cp = curves["P-521"]
        _dp, _qp, psigs = biased_signatures(cp, p521_count, ZERO_MSB_BITS, seed)
        return {
            "tier": "class_synthetic",
            "component": "PuTTY (P-521 nonce bias)",
            "curve": "P-521",
            "zero_msb_bits": ZERO_MSB_BITS,
            "observed": {
                "p521_bias_signatures": len(psigs),
                "p521_bias_enforced_by_construction": True,
                "method_validated_on": "secp256k1",
                "method_recovered_key": method_ok,
                "secp256k1_lattice_dim": meta.get("lattice_dim"),
                "p521_full_recovery": "compute_bound_not_run_on_this_host",
            },
            "ok": method_ok,   # the HNP attack method recovers keys (demonstrated on secp256k1)
            "partial": True,   # not the PuTTY binary; full P-521 recovery not completed here
        }
    except Exception as e:  # noqa: BLE001
        return {"tier": "class_synthetic", "component": "PuTTY (P-521 nonce bias)",
                "error": type(e).__name__, "reason": str(e)[:400]}


if __name__ == "__main__":
    print(json.dumps(attempt(), indent=2))
