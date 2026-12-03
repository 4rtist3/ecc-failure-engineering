"""Track E+ — ECDSA key recovery when nonces satisfy a known linear relation.

If k_{i+1} = A·k_i + C (mod n) with A, C known — e.g. consecutive outputs of a Linear
Congruential Generator used as the nonce source — two signatures suffice. This is a CLOSED-FORM
ALGEBRAIC solve, NOT a lattice attack:

  k0 = a0 + t0·d,  k1 = a1 + t1·d,  k1 = A·k0 + C
  => d·(t1 − A·t0) = A·a0 + C − a1
  => d = (A·a0 + C − a1) · (t1 − A·t0)^{-1}  (mod n)

a_i = h_i/s_i, t_i = r_i/s_i. The recovered d is verified on the curve (d·G == Q) before return.
"""

import hashlib
import random

from lab.common.ec import Curve, mul


def _h(msg: bytes, n: int) -> int:
    e = int.from_bytes(hashlib.sha256(msg).digest(), "big")
    return e >> max(0, 256 - n.bit_length())


def _at(sig, n):
    h, r, s = sig
    sinv = pow(s, -1, n)
    return h * sinv % n, r * sinv % n  # a, t


def sign_linear(c: Curve, A: int, C: int, seed: int):
    """Two signatures whose nonces satisfy k1 = A*k0 + C (mod n)."""
    n = c.n
    rng = random.Random(seed)
    d = rng.randrange(1, n)
    Q = mul(c, d, c.G)
    k0 = rng.randrange(1, n)
    k1 = (A * k0 + C) % n
    sigs = []
    for idx, k in ((0, k0), (1, k1)):
        R = mul(c, k, c.G)
        r = R[0] % n
        h = _h(f"lin-{seed}-{idx}".encode(), n)
        s = pow(k, -1, n) * (h + r * d) % n
        sigs.append((h, r, s))
    return d, Q, sigs, {"A": A, "C": C}


def recover_linear(c: Curve, Q, sig0, sig1, A: int, C: int):
    """Closed-form recovery of d from two signatures with k1 = A*k0 + C. Return (d|None, meta)."""
    n = c.n
    meta = {"method": "algebraic (not lattice): closed-form from k1 = A*k0 + C"}
    a0, t0 = _at(sig0, n)
    a1, t1 = _at(sig1, n)
    denom = (t1 - A * t0) % n
    if denom == 0:
        return None, meta
    d = (A * a0 + C - a1) * pow(denom, -1, n) % n
    if d and mul(c, d, c.G) == Q:
        return d, meta
    return None, meta
