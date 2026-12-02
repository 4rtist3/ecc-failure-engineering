"""Generic ECDSA sign/verify over any lab Curve (not constant-time; lab use)."""

from lab.common.ec import Curve, Point, add, mul


def sign(c: Curve, d: int, z: int, k: int) -> tuple[int, int]:
    n = c.n
    r = mul(c, k, c.G)[0] % n
    s = pow(k, -1, n) * (z + r * d) % n
    return r, s


def verify(c: Curve, Q: Point, z: int, r: int, s: int) -> bool:
    n = c.n
    if not (0 < r < n and 0 < s < n):
        return False
    w = pow(s, -1, n)
    X = add(c, mul(c, z * w % n, c.G), mul(c, r * w % n, Q))
    return X is not None and X[0] % n == r
