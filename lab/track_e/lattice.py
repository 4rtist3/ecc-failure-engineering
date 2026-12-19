"""Track E+ — general Hidden Number Problem solver with recentering.

Every leak model reduces to: k_i = a_i + t_i·d (mod n) with k_i in a known interval of width B.
This solver takes the transformed (t, a, B) and recovers d by a Boneh–Venkatesan / HGS lattice
with a Kannan embedding. Recentering (modelling k_i − B/2 ∈ [−B/2, B/2)) shrinks the target by a
factor 2 — one extra effective bit of bias — which lets LLL alone recover marginal cases such as
P-521 with a 9-bit nonce bias (recovered in ~1.5s; without recentering even long BKZ failed).

Reduction is LLL only: with recentering it suffices for every case in this project, and fpylll's
BKZ was found to crash on large-modulus (e.g. 256/521-bit) lattices, so it is not used. A
candidate is returned ONLY after it is verified on the curve (d·G == Q); otherwise None.
"""

from fpylll import LLL, IntegerMatrix

from lab.common.ec import Curve, Point, mul


def hnp_from_msb(c: Curve, sigs, zero_msb_bits: int):
    """Transform MSB-zero-biased signatures into (t, a, B) for recover_hnp."""
    n = c.n
    B = 1 << (n.bit_length() - zero_msb_bits)
    t = [r * pow(s, -1, n) % n for _, r, s in sigs]
    a = [h * pow(s, -1, n) % n for h, _, s in sigs]
    return t, a, B


def build_matrix(n: int, t: list[int], a: list[int], B: int, recenter: bool = True):
    """Build the (m+2)-dimensional Kannan-embedded HNP lattice. Returns `(M, beff)`.

    The basis is block-lower-triangular: rows `0..m-1` are `n²` on the diagonal, row `m` carries
    `n·t_i` and `beff`, row `m+1` carries `n·a_eff_i` and `n·beff`, so
    `det(M) = n^(2m+1) · beff²` exactly (proved by block expansion; `lab/tests/test_track_e_lattice_profile.py`
    checks it against a fraction-free determinant on a toy curve). `(None, 0)` when the bound is empty.
    """
    m = len(t)
    beff = B // 2 if recenter else B
    if beff <= 0:
        return None, 0
    a_eff = [(a[i] - (B // 2)) % n for i in range(m)] if recenter else [a[i] % n for i in range(m)]

    M = IntegerMatrix(m + 2, m + 2)
    for i in range(m):
        M[i, i] = n * n
        M[m, i] = n * t[i]
        M[m + 1, i] = n * a_eff[i]
    M[m, m] = beff
    M[m + 1, m + 1] = n * beff
    return M, beff


def recover_hnp(c: Curve, Q: Point, t: list[int], a: list[int], B: int,
                recenter: bool = True, keep_matrix: bool = False):
    """Recover d from k_i = a_i + t_i·d (mod n), 0 <= k_i < B. Return (d | None, meta).

    There is no block-size parameter: reduction is LLL only (see module docs), so reporting one
    would describe a BKZ run that never happens.
    `keep_matrix=True` additionally returns the LLL-reduced basis as `meta["matrix"]` (an fpylll
    IntegerMatrix) so a profiler can read the row norms and compute the root Hermite factor; the default
    keeps the previous behaviour (meta carries only JSON-serialisable scalars).
    """
    n = c.n
    m = len(t)
    M, beff = build_matrix(n, t, a, B, recenter)
    if M is None:
        return None, {"error": "bound too small"}
    meta = {"lattice_dim": m + 2, "bound_bits": beff.bit_length(),
            "recentered": recenter, "reductions": "LLL"}

    LLL.reduction(M)
    if keep_matrix:
        meta["matrix"] = M
    for row in range(M.nrows):
        if abs(M[row, m + 1]) != n * beff:
            continue
        for cand in (M[row, m] // beff, -M[row, m] // beff):
            d = cand % n
            if d and mul(c, d, c.G) == Q:
                return d, meta
    return None, meta
