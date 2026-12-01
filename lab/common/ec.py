"""Affine short-Weierstrass arithmetic over F_p.

NOT constant-time. For toy curves, lab targets and verification only.
"""

from dataclasses import dataclass

Point = tuple[int, int] | None  # None is the point at infinity


@dataclass(frozen=True)
class Curve:
    name: str
    p: int
    a: int
    b: int
    G: tuple[int, int]
    n: int
    h: int


def is_on_curve(c: Curve, P: Point) -> bool:
    if P is None:
        return True
    x, y = P
    if not (0 <= x < c.p and 0 <= y < c.p):
        return False
    return (y * y - (x * x * x + c.a * x + c.b)) % c.p == 0


def neg(c: Curve, P: Point) -> Point:
    if P is None:
        return None
    return (P[0], (-P[1]) % c.p)


def add(c: Curve, P: Point, Q: Point) -> Point:
    if P is None:
        return Q
    if Q is None:
        return P
    x1, y1 = P
    x2, y2 = Q
    p = c.p
    if x1 == x2:
        if (y1 + y2) % p == 0:
            return None
        lam = (3 * x1 * x1 + c.a) * pow(2 * y1, -1, p) % p
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, p) % p
    x3 = (lam * lam - x1 - x2) % p
    return (x3, (lam * (x1 - x3) - y1) % p)


def mul(c: Curve, k: int, P: Point) -> Point:
    if k < 0:
        return mul(c, -k, neg(c, P))
    R: Point = None
    Q = P
    while k:
        if k & 1:
            R = add(c, R, Q)
        Q = add(c, Q, Q)
        k >>= 1
    return R
