"""secp256k1 ECDSA primitives in pure Python (over lab.common.ec).

For the Track G verifier corpus only: a handful of signatures, not constant-time, not for
production. The signing nonce k is supplied by the caller so vectors are reproducible.
"""

from lab.common.ec import Curve, Point, add, mul, neg

# secp256k1 domain parameters.
_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
CURVE = Curve("secp256k1", _P, 0, 7, (_GX, _GY), _N, 1)


def is_low_s(s: int) -> bool:
    return 0 < s <= CURVE.n // 2


def sign(d: int, z: int, k: int, *, recovery: bool = False):
    """ECDSA sign; returns (r, s) or (r, s, v) when recovery=True. Raises on a degenerate k."""
    R = mul(CURVE, k, CURVE.G)
    if R is None:
        raise ValueError("k·G is infinity")
    r = R[0] % CURVE.n
    if r == 0:
        raise ValueError("r == 0")
    s = (pow(k, -1, CURVE.n) * (z + r * d)) % CURVE.n
    if s == 0:
        raise ValueError("s == 0")
    if not recovery:
        return r, s
    v = (R[1] & 1) | (0 if R[0] < CURVE.n else 2)
    return r, s, v


def verify(Q: Point, z: int, r: int, s: int) -> bool:
    n = CURVE.n
    if not (0 < r < n and 0 < s < n):
        return False
    w = pow(s, -1, n)
    u1, u2 = (z * w) % n, (r * w) % n
    X = add(CURVE, mul(CURVE, u1, CURVE.G), mul(CURVE, u2, Q))
    if X is None:
        return False
    return X[0] % n == r


def ecrecover(z: int, r: int, s: int, v: int) -> Point | None:
    """Recover the public key Q from a signature. v low bit = R.y parity, bit 1 = r overflow."""
    n, p = CURVE.n, CURVE.p
    if not (0 < r < n and 0 < s < n):
        return None
    x = r + n if (v & 2) else r
    if x >= p:
        return None
    y2 = (x * x * x + CURVE.a * x + CURVE.b) % p
    y = pow(y2, (p + 1) // 4, p)
    if (y * y) % p != y2:
        return None
    if (y & 1) != (v & 1):
        y = p - y
    R = (x, y)
    rinv = pow(r, -1, n)
    # Q = r^{-1} (s·R − z·G)
    Q = mul(CURVE, rinv, add(CURVE, mul(CURVE, s, R), neg(CURVE, mul(CURVE, z % n, CURVE.G))))
    return Q


if __name__ == "__main__":  # pragma: no cover
    print(CURVE)
