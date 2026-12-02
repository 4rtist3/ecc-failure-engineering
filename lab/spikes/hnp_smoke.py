"""A07 spike: ECDSA with MSB-biased nonces -> HNP -> lattice (fpylll). Smoke test only.

Not the Track E solver (that lives in lab/track_e, M6). Signing is plain Python, no library,
so the bias is exactly what we state: k < 2^(bitlen(n) - zero_msb_bits).

Lattice (Boneh-Venkatesan / Howgrave-Graham-Smart form, Kannan embedding), m signatures:
    k_i = a_i + t_i * d (mod n),  t_i = r_i / s_i,  a_i = h_i / s_i,  0 <= k_i < B
Rows, all scaled by n to stay integral:
    n^2 * e_i                      (i = 1..m)
    (n*t_1, ..., n*t_m, B, 0)
    (n*a_1, ..., n*a_m, 0, n*B)
Short vector: (n*k_1, ..., n*k_m, d*B, n*B) up to sign.
"""

import hashlib
import random

from fpylll import BKZ, LLL, IntegerMatrix

from lab.common.ec import Curve, mul


def _h(msg: bytes, n: int) -> int:
    e = int.from_bytes(hashlib.sha256(msg).digest(), "big")
    return e >> max(0, 256 - n.bit_length())


def biased_signatures(c: Curve, count: int, zero_msb_bits: int, seed: int):
    """Return (d, Q, [(h, r, s)]) with nonces whose top `zero_msb_bits` bits are zero."""
    rng = random.Random(seed)
    n = c.n
    d = rng.randrange(1, n)
    Q = mul(c, d, c.G)
    bound = 1 << (n.bit_length() - zero_msb_bits)
    sigs = []
    while len(sigs) < count:
        h = _h(f"msg-{seed}-{len(sigs)}".encode(), n)
        k = rng.randrange(1, bound)
        r = mul(c, k, c.G)[0] % n
        s = pow(k, -1, n) * (h + r * d) % n
        if r and s:
            sigs.append((h, r, s))
    return d, Q, sigs


def recover_key_hnp(c: Curve, Q, sigs, zero_msb_bits: int, block_size: int = 20) -> int | None:
    n = c.n
    B = 1 << (n.bit_length() - zero_msb_bits)
    m = len(sigs)
    t = [r * pow(s, -1, n) % n for h, r, s in sigs]
    a = [h * pow(s, -1, n) % n for h, r, s in sigs]
    M = IntegerMatrix(m + 2, m + 2)
    for i in range(m):
        M[i, i] = n * n
        M[m, i] = n * t[i]
        M[m + 1, i] = n * a[i]
    M[m, m] = B
    M[m + 1, m + 1] = n * B

    def scan(mat) -> int | None:
        for row in range(mat.nrows):
            if abs(mat[row, m + 1]) != n * B:
                continue
            for cand in (mat[row, m] // B, -mat[row, m] // B):
                d = cand % n
                if d and mul(c, d, c.G) == Q:
                    return d
        return None

    LLL.reduction(M)
    found = scan(M)
    if found is None:
        BKZ.reduction(M, BKZ.Param(block_size))
        found = scan(M)
    return found
