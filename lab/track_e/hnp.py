"""Hidden Number Problem core for Track E: biased-nonce ECDSA signing and lattice key recovery.

Promoted from the M1 HNP smoke spike (since removed; `lab/tests/test_hnp_smoke.py` now exercises this module). Signing is plain Python (no library), so
the nonce bias is exactly as stated. Recovery uses the Boneh–Venkatesan / Howgrave-Graham–Smart
lattice with a Kannan embedding, reduced by LLL (fpylll); recentering in lattice.py removes the need for BKZ.

    k_i = a_i + t_i·d (mod n),  t_i = r_i/s_i,  a_i = h_i/s_i,  0 <= k_i < B = 2^(bitlen(n)-bits)
"""

import hashlib
import random

from lab.common.ec import Curve, Point, mul

# Leak models (E01). Only msb_zero is implemented in M6; others are declared for the taxonomy.
LEAK_MODELS = {
    "msb_zero": "top `zero_msb_bits` bits are zero; solved (Track E, recover_msb)",
    "msb_known": "top bits are a known value; solved (Track E+, leak_models.recover_msb_known)",
    "lsb_known": "low bits are a known value; solved (Track E+, leak_models.recover_lsb_known)",
    "window": "high and low bits known; solved (Track E+, leak_models.recover_window)",
    "linear": "k_{i+1}=A*k_i+C, A,C known; solved algebraically (Track E+, linear_nonce)",
    "reuse": "handled by baseline C (closed form), not the lattice",
}


def _h(msg: bytes, n: int) -> int:
    e = int.from_bytes(hashlib.sha256(msg).digest(), "big")
    return e >> max(0, 256 - n.bit_length())


def biased_signatures(c: Curve, count: int, zero_msb_bits: int, seed: int):
    """Return (d, Q, [(h, r, s)]) with nonces whose top `zero_msb_bits` bits are zero.

    zero_msb_bits == 0 means full-range nonces (the secure control: no exploitable bias).
    """
    rng = random.Random(seed)
    n = c.n
    d = rng.randrange(1, n)
    Q = mul(c, d, c.G)
    bound = 1 << (n.bit_length() - zero_msb_bits) if zero_msb_bits > 0 else n
    sigs = []
    i = 0
    while len(sigs) < count:
        h = _h(f"msg-{seed}-{i}".encode(), n)
        i += 1
        k = rng.randrange(1, bound)
        R = mul(c, k, c.G)
        if R is None:
            continue
        r = R[0] % n
        s = pow(k, -1, n) * (h + r * d) % n
        if r and s:
            sigs.append((h, r, s))
    return d, Q, sigs


def recover_msb(c: Curve, Q: Point, sigs, zero_msb_bits: int, block_size: int = 20):
    """Recover d from MSB-zero-biased signatures. Delegates to the general solver.

    Uses recenter=False so the lattice is byte-identical to the original M6 implementation
    (no change to the lattice; recovery is now LLL-only). The recentering improvement is available via recover_hnp directly
    (used for marginal-bias cases such as P-521).
    """
    from lab.track_e.lattice import hnp_from_msb, recover_hnp

    t, a, B = hnp_from_msb(c, sigs, zero_msb_bits)
    return recover_hnp(c, Q, t, a, B, recenter=False, block_size=block_size)
