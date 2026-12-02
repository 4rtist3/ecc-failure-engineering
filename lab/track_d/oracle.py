"""Track D ECDH validation oracle — the attack target, vulnerable and fixed.

Holds a static ECDH scalar d. `query(P, guess)` answers only accept/reject: it reports
whether guess·P equals the receiver's shared point d·P. For a point of small order r on an
invalid curve this leaks d mod r (guess ∈ [0, r)); CRT over enough primes recovers d.

- validate=False (vulnerable): skips the on-curve check and computes d·P on any point.
- validate=True (fixed): rejects a point not on the target curve BEFORE any scalar op.

The EC addition formulas use only `a`, so d·P on a wrong-curve point is still well defined.
The key is derived from the full point (x, y), so only guess ≡ d (mod r) accepts — no ±d
ambiguity. The scalar d is private: query returns bool and repr hides it.
"""

from lab.common.ec import Curve, Point, mul
from lab.common.invalid_curve import TARGET, classify_point


def _arith_curve(P: Point) -> Curve:
    """A curve carrying the point's own b' (arithmetic uses only p, a — b is irrelevant)."""
    x, y = P
    bp = (y * y - x * x * x - TARGET.a * x) % TARGET.p
    return Curve(f"arith-b{bp}", TARGET.p, TARGET.a, bp, (0, 0), 0, 1)


class EcdhOracle:
    def __init__(self, d: int, *, validate: bool, x_only: bool = False) -> None:
        self._d = d
        self._validate = validate
        # x_only derives the key from the x-coordinate alone, so both +d and -d mod r accept —
        # the classic ±d ambiguity. Default full-point comparison is unambiguous.
        self._x_only = x_only

    def query(self, P: Point, guess: int) -> bool:
        if self._validate and classify_point(TARGET, P) != "valid":
            return False
        c = TARGET if classify_point(TARGET, P) == "valid" else _arith_curve(P)
        shared, probe = mul(c, self._d, P), mul(c, guess, P)
        if self._x_only:
            sx = None if shared is None else shared[0]
            px = None if probe is None else probe[0]
            return sx == px
        return shared == probe

    def __repr__(self) -> str:
        return f"EcdhOracle(validate={self._validate})"


def honest_shared(d: int, P_valid: Point) -> Point:
    """Legitimate ECDH shared point on the target curve."""
    return mul(TARGET, d, P_valid)
