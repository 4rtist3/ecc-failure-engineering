"""Exhaustive (linear-search) solver for ECDLP: d = 1..n-1, d*G compared to Q.

Returns (d, group_ops); d is None if Q is not a multiple of G in the searched range.
Kept as the baseline-A slow reference for tiny toy curves and tests (not part of the historical
baseline-A CSV, which covers BSGS and Pollard rho).
"""

from lab.common.ec import Curve, Point, add


def exhaustive(c: Curve, G: Point, Q: Point, n: int) -> tuple[int | None, int]:
    P: Point = None
    for d in range(1, n):
        P = add(c, P, G)
        if P == Q:
            return d, d
    return None, max(0, n - 1)
