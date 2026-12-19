"""Track D ECDH validation oracle — the attack target, vulnerable and fixed.

Holds a static ECDH scalar d. `query(P, guess)` answers only accept/reject: it reports
whether guess·P equals the receiver's shared point d·P. For a point of small order r on an
invalid curve this leaks d mod r (guess ∈ [0, r)); CRT over enough primes recovers d.

- validate=False (vulnerable): skips the on-curve check and computes d·P on any point the
  decoder can express.
- validate=True (fixed): rejects a point not on the target curve BEFORE any scalar op.
- both builds: a point at infinity or a coordinate outside [0, p) is refused at the decoder, before
  the oracle is reached (D4 records `vulnerable_behavior = reject` for both fixtures).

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


#: d·P depends only on (d, P) and one attack asks the SAME point with r-1 guesses, so the shared
#: point is remembered. Bounded: the key is attacker-supplied, an unbounded map would be a leak.
_CACHE_LIMIT = 64


class EcdhOracle:
    def __init__(self, d: int, *, validate: bool, x_only: bool = False) -> None:
        self._d = d
        self._validate = validate
        # x_only derives the key from the x-coordinate alone, so both +d and -d mod r accept —
        # the classic ±d ambiguity. Default full-point comparison is unambiguous.
        self._x_only = x_only
        self._shared: dict[Point, Point | None] = {}

    def _shared_point(self, c: Curve, P: Point) -> Point | None:
        if P not in self._shared:
            if len(self._shared) >= _CACHE_LIMIT:
                self._shared.clear()
            self._shared[P] = mul(c, self._d, P)
        return self._shared[P]

    def query(self, P: Point, guess: int) -> bool:
        # One classification per query: the on-curve check IS the security control, so it runs on
        # every call (only the arithmetic it gates is remembered).
        kind = classify_point(TARGET, P)
        if kind in ("infinity", "out_of_range"):
            # Protocol-level rejection, identical in both builds: a fixed-width octet string cannot
            # express the point at infinity and the decoder refuses a coordinate outside [0, p).
            # D4 records `vulnerable_behavior = reject` for both, so the missing on-curve check must
            # not turn them into an accept — or into a crash.
            return False
        if self._validate and kind != "valid":
            return False
        c = TARGET if kind == "valid" else _arith_curve(P)
        shared, probe = self._shared_point(c, P), mul(c, guess, P)
        if self._x_only:
            sx = None if shared is None else shared[0]
            px = None if probe is None else probe[0]
            return sx == px
        return shared == probe

    def __repr__(self) -> str:
        return f"EcdhOracle(validate={self._validate})"
