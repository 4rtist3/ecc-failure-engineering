"""Independent cross-check of the Track E HNP recovery on the SAME synthetic data.

The external references named by the plan (the `bdd-predicate` solver and BreakingECDSAwithLLL) are not
vendored and the lab is offline, so they are reported as unavailable (REQ stays `partial` for that
reference). What IS run is a second, independent solver written for this check: exact-rational LLL
(`fractions.Fraction`, no fpylll) + Babai nearest-plane on a *CVP* formulation of the HNP, whereas the
production path (`lattice.recover_hnp`) uses fpylll on a Kannan-embedding SVP lattice. Same inputs
(t, a, B), different code and different lattice — agreement is then meaningful evidence.

Result: {"status": "agree" | "disagree", "external_status": "unavailable"}. `disagree` is a failure of one solver.
"""

from fractions import Fraction

from lab.common.curves import load_d1
from lab.common.ec import mul
from lab.track_e.hnp import biased_signatures
from lab.track_e.lattice import hnp_from_msb, recover_hnp

EXTERNAL = "bdd-predicate / BreakingECDSAwithLLL: not vendored, lab is offline"


def _gso(b):
    m = len(b)
    bs, mu = [], [[Fraction(0)] * m for _ in range(m)]
    for i in range(m):
        v = [Fraction(x) for x in b[i]]
        for j in range(i):
            mu[i][j] = sum(Fraction(x) * y for x, y in zip(b[i], bs[j])) / sum(y * y for y in bs[j])
            v = [x - mu[i][j] * y for x, y in zip(v, bs[j])]
        bs.append(v)
    return bs, mu


def _lll(b, delta=Fraction(3, 4)):
    b = [list(r) for r in b]
    k = 1
    while k < len(b):
        bs, mu = _gso(b)
        for j in range(k - 1, -1, -1):
            q = round(mu[k][j])
            if q:
                b[k] = [x - q * y for x, y in zip(b[k], b[j])]
                bs, mu = _gso(b)
        n_k = sum(y * y for y in bs[k])
        n_p = sum(y * y for y in bs[k - 1])
        if n_k >= (delta - mu[k][k - 1] ** 2) * n_p:
            k += 1
        else:
            b[k], b[k - 1] = b[k - 1], b[k]
            k = max(k - 1, 1)
    return b


def independent_recover(n: int, t, a, B: int):
    """CVP/Babai: find d with k_i = a_i + t_i·d (mod n) in [0, B). Returns d | None (unverified)."""
    m = len(t)
    half = B // 2
    S = n  # integer scaling so the last coordinate (B per unit of d) is commensurate
    basis = [[S * n if j == i else 0 for j in range(m)] + [0] for i in range(m)]
    basis.append([S * t[i] for i in range(m)] + [B])
    target = [S * ((half - a[i]) % n) for i in range(m)] + [0]
    red = _lll(basis)
    bs, _ = _gso(red)
    w = [Fraction(x) for x in target]
    for i in range(len(red) - 1, -1, -1):
        c = round(sum(x * y for x, y in zip(w, bs[i])) / sum(y * y for y in bs[i]))
        w = [x - c * y for x, y in zip(w, red[i])]
    close = [Fraction(x) - r for x, r in zip(target, w)]  # the lattice vector Babai found
    if close[-1] % B:
        return None
    return int(close[-1] // B) % n


def cross_check(seed: int = 5, count: int = 5, zero_msb_bits: int = 128) -> dict:
    """Synthetic HNP on secp256k1 (top `zero_msb_bits` nonce bits zero), solved two independent ways.

    The in-tree independent solver is always available: its failure is `disagree` and its crashes propagate
    (never masked as `unavailable`). Only the EXTERNAL reference is `unavailable` (reported in `external`)."""
    c = load_d1()["secp256k1"]
    d, Q, sigs = biased_signatures(c, count, zero_msb_bits, seed)
    t, a, B = hnp_from_msb(c, sigs, zero_msb_bits)
    ours, _ = recover_hnp(c, Q, t, a, B, recenter=True)
    theirs = independent_recover(c.n, t, a, B)
    ok = theirs is not None and 0 < theirs < c.n and mul(c, theirs, c.G) == Q
    base = {"ours": ours, "independent": theirs if ok else None,
            "external": EXTERNAL, "external_status": "unavailable",
            "independent_solver": "exact-rational LLL + Babai CVP (in-tree, fpylll-free)",
            "n_sigs": count, "zero_msb_bits": zero_msb_bits}
    if ok and ours == d == theirs:
        return {**base, "status": "agree", "verified": True}
    return {**base, "status": "disagree", "verified": False, "true_d_matches_ours": ours == d}
