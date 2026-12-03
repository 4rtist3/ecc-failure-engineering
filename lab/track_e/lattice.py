"""Track E+ — general Hidden Number Problem solver with recentering.

Every leak model reduces to: k_i = a_i + t_i·d (mod n) with k_i in a known interval of width B.
This solver takes the transformed (t, a, B) and recovers d by a Boneh–Venkatesan / HGS lattice
with a Kannan embedding. Recentering (modelling k_i − B/2 ∈ [−B/2, B/2)) shrinks the target by a
factor 2 — one extra effective bit of bias — which is what makes marginal cases (e.g. P-521 with
a 9-bit nonce bias) recover under LLL alone. recover_msb delegates here with recenter on.

A candidate is returned ONLY after it is verified on the curve (d·G == Q); otherwise None.
"""

from fpylll import BKZ, LLL, IntegerMatrix

from lab.common.ec import Curve, Point, mul


def hnp_from_msb(c: Curve, sigs, zero_msb_bits: int):
    """Transform MSB-zero-biased signatures into (t, a, B) for recover_hnp."""
    n = c.n
    B = 1 << (n.bit_length() - zero_msb_bits)
    t = [r * pow(s, -1, n) % n for _, r, s in sigs]
    a = [h * pow(s, -1, n) % n for h, _, s in sigs]
    return t, a, B


def recover_hnp(c: Curve, Q: Point, t: list[int], a: list[int], B: int,
                recenter: bool = True, block_size: int = 20):
    """Recover d from k_i = a_i + t_i·d (mod n), 0 <= k_i < B. Return (d | None, meta)."""
    n = c.n
    m = len(t)
    beff = B // 2 if recenter else B
    if beff <= 0:
        return None, {"error": "bound too small"}
    a_eff = [(a[i] - (B // 2)) % n for i in range(m)] if recenter else [a[i] % n for i in range(m)]

    M = IntegerMatrix(m + 2, m + 2)
    for i in range(m):
        M[i, i] = n * n
        M[m, i] = n * t[i]
        M[m + 1, i] = n * a_eff[i]
    M[m, m] = beff
    M[m + 1, m + 1] = n * beff
    meta = {"lattice_dim": m + 2, "bound_bits": beff.bit_length(),
            "block_size": block_size, "recentered": recenter, "reductions": "LLL"}

    def scan(mat):
        for row in range(mat.nrows):
            if abs(mat[row, m + 1]) != n * beff:
                continue
            for cand in (mat[row, m] // beff, -mat[row, m] // beff):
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
