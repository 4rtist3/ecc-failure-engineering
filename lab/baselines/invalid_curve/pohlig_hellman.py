"""Pohlig–Hellman discrete log on a smooth-order curve (baseline B).

Reduces the DLP on a group of smooth order N = ∏ q_i to one small DLP per prime-power
factor via BSGS, then recombines with CRT. Independent verification is dG == Q.
"""

from math import prod

from lab.baselines.ecdlp.bsgs import bsgs
from lab.common.ec import Curve, Point, mul
from lab.common.numtheory import crt


def solve(c: Curve, G: Point, Q: Point, order_factors: list[int]) -> tuple[int | None, int]:
    """Return (d, group_ops) with d ≡ dlog_G(Q) (mod N), N = prod(order_factors)."""
    n = prod(order_factors)
    residues, moduli, ops = [], [], 0
    for q in order_factors:
        cof = n // q
        g_q, q_q = mul(c, cof, G), mul(c, cof, Q)
        e, o = bsgs(c, g_q, q_q, q)
        ops += o
        if e is None:
            return None, ops
        residues.append(e)
        moduli.append(q)
    d, _ = crt(residues, moduli)
    return d, ops
