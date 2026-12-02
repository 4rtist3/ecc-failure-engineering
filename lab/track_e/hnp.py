"""Hidden Number Problem core for Track E: biased-nonce ECDSA signing and lattice key recovery.

Promoted from the M1 spike (lab/spikes/hnp_smoke.py). Signing is plain Python (no library), so
the nonce bias is exactly as stated. Recovery uses the Boneh–Venkatesan / Howgrave-Graham–Smart
lattice with a Kannan embedding, reduced by LLL then BKZ (fpylll).

    k_i = a_i + t_i·d (mod n),  t_i = r_i/s_i,  a_i = h_i/s_i,  0 <= k_i < B = 2^(bitlen(n)-bits)
"""

import hashlib
import random

from fpylll import BKZ, LLL, IntegerMatrix

from lab.common.ec import Curve, Point, mul

# Leak models (E01). Only msb_zero is implemented in M6; others are declared for the taxonomy.
LEAK_MODELS = {
    "msb_zero": "top `zero_msb_bits` bits of each nonce are zero; bound B = 2^(bitlen(n)-bits)",
    "lsb_known": "declared only (not solved in M6)",
    "bounded": "declared only",
    "bias": "declared only",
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
    """Recover d from MSB-biased-nonce signatures. Return (d | None, meta)."""
    n = c.n
    B = 1 << (n.bit_length() - zero_msb_bits)
    m = len(sigs)
    t = [r * pow(s, -1, n) % n for _, r, s in sigs]
    a = [h * pow(s, -1, n) % n for h, _, s in sigs]
    M = IntegerMatrix(m + 2, m + 2)
    for i in range(m):
        M[i, i] = n * n
        M[m, i] = n * t[i]
        M[m + 1, i] = n * a[i]
    M[m, m] = B
    M[m + 1, m + 1] = n * B
    meta = {"lattice_dim": m + 2, "bound_bits": B.bit_length(), "block_size": block_size, "reductions": "LLL"}

    def scan(mat):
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
        meta["reductions"] = "LLL+BKZ"
        found = scan(M)
    return found, meta
