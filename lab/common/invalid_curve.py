"""Invalid-curve / small-subgroup primitives for Track D and baseline B.

The target is a toy "P-256-shaped" short-Weierstrass curve of prime order and cofactor 1
(so every on-curve point is a valid group member). An ECDH receiver that does NOT check an
incoming point is on this curve computes d·P with the same addition formulas (they use only
`a`, never `b`), so a point on a *different* curve E_{a,b'} is processed too. When that curve
has smooth order we get points of small prime order r, and querying an oracle leaks d mod r;
CRT over enough primes recovers d. See docs/adr/0007-track-d-oracle-model.md.

Curve families and the small-order source points were fixed by an offline search
(lab/tools/find_invalid_curves.py style); p ≡ 3 (mod 4) so sqrt = v**((p+1)/4).
"""

from lab.common.ec import Curve, add, is_on_curve, mul

# Toy P-256-shaped target: y^2 = x^3 + 2x + 54 over F_65519, prime order, cofactor 1.
TARGET = Curve("toy-p256-shaped", 65519, 2, 54, (4, 34290), 65357, 1)

# Order below which a point on an invalid curve counts as a usable small-subgroup point.
SMALL_ORDER_BOUND = 64

# Invalid curves (same p, a; different b) with smooth order, source of small-order points.
# b=1  → group order 65268 = 2^2·3^2·7^2·37   (primes 3, 7, 37)
# b=6  → group order 65296 = 2^4·7·11·53       (primes 11, 53)
_SMOOTH_B = (1, 6)


def _invalid_curve(b: int, order: int = 0) -> Curve:
    return Curve(f"inv-b{b}", TARGET.p, TARGET.a, b, (0, 0), order, 1)


def _sqrt(v: int) -> int | None:
    p = TARGET.p
    r = pow(v % p, (p + 1) // 4, p)
    return r if (r * r) % p == v % p else None


def point_order(c: Curve, P) -> int:
    """Smallest k>0 with k·P == O. Bounded by the curve's group order (c.n) when known,
    else by SMALL_ORDER_BOUND (callers use this only for small-order points)."""
    cap = c.n if c.n else SMALL_ORDER_BOUND
    R = P
    for k in range(1, cap + 1):
        if R is None:
            return k
        R = add(c, R, P)
    raise ValueError("order exceeds cap")


def _count_order(b: int) -> int:
    from lab.common.curves import count_points

    return count_points(TARGET.p, TARGET.a, b)


def classify_point(target: Curve, P) -> str:
    """One of valid | infinity | out_of_range | off_curve | invalid_subgroup."""
    if P is None:
        return "infinity"
    x, y = P
    p = target.p
    if not (0 <= x < p and 0 <= y < p):
        return "out_of_range"
    if is_on_curve(target, P):
        return "valid"
    # On curve E_{a,b'} with b' = y^2 - x^3 - a·x; small order there → usable subgroup point.
    bp = (y * y - x * x * x - target.a * x) % p
    c = _invalid_curve(bp)
    R = P
    for _ in range(1, SMALL_ORDER_BOUND + 1):
        if R is None:
            return "invalid_subgroup"
        R = add(c, R, P)
    return "off_curve"


def _factor(n: int) -> set[int]:
    primes, d = set(), 2
    while d * d <= n:
        while n % d == 0:
            primes.add(d)
            n //= d
        d += 1
    if n > 1:
        primes.add(n)
    return primes


def _extract(b: int, r: int):
    """A point of exact prime order r on invalid curve E_{a,b}, or None."""
    order = _count_order(b)
    if order % r:
        return None
    c = _invalid_curve(b, order)
    cof = order // r
    for x in range(1, TARGET.p):
        rhs = (x * x * x + c.a * x + b) % TARGET.p
        y = _sqrt(rhs)
        if y is None:
            continue
        P = mul(c, cof, (x, y))
        if P is not None and mul(c, r, P) is None:
            return P, r, c
    return None


def small_order_points(max_order: int) -> list[tuple[tuple[int, int], int, Curve]]:
    """Points of distinct small prime order r ≤ max_order on the smooth invalid curves.

    Deterministic: one point per distinct prime, from the fixed _SMOOTH_B curves.
    """
    out, seen = [], set()
    for b in _SMOOTH_B:
        order = _count_order(b)
        for r in sorted(_factor(order)):
            if r % 2 == 0 or r > max_order or r in seen:
                continue
            res = _extract(b, r)
            if res is not None:
                out.append(res)
                seen.add(r)
    return out
