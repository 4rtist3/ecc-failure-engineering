"""Generic ECDSA sign/verify over any lab Curve (not constant-time; lab use)."""

import hashlib
import hmac

from lab.common.ec import Curve, Point, add, mul


def sign(c: Curve, d: int, z: int, k: int) -> tuple[int, int]:
    """ECDSA sign. Raises ValueError on a degenerate nonce, exactly like `secp256k1.sign`: k·G at
    infinity, r == 0 or s == 0 are not signatures, and returning them would put an invalid (r, s) into
    a corpus or a holdout check."""
    n = c.n
    R = mul(c, k, c.G)
    if R is None:
        raise ValueError("k·G is infinity")
    r = R[0] % n
    if r == 0:
        raise ValueError("r == 0")
    s = pow(k, -1, n) * (z + r * d) % n
    if s == 0:
        raise ValueError("s == 0")
    return r, s


def verify(c: Curve, Q: Point, z: int, r: int, s: int) -> bool:
    n = c.n
    if not (0 < r < n and 0 < s < n):
        return False
    w = pow(s, -1, n)
    X = add(c, mul(c, z * w % n, c.G), mul(c, r * w % n, Q))
    return X is not None and X[0] % n == r


def rfc6979_k(d: int, z: int, n: int, hashfunc=hashlib.sha256) -> int:
    """Deterministic ECDSA nonce, RFC 6979 section 3.2 (HMAC_DRBG).

    `z` is the integer form of the message hash, already reduced to the leftmost qlen bits
    (bits2int(H(m))); it is re-reduced mod n for the bits2octets step as the RFC requires."""
    qlen = n.bit_length()
    rolen = (qlen + 7) // 8
    hlen = hashfunc().digest_size

    def int2octets(x: int) -> bytes:
        return x.to_bytes(rolen, "big")

    def bits2int(b: bytes) -> int:
        v = int.from_bytes(b, "big")
        blen = len(b) * 8
        return v >> (blen - qlen) if blen > qlen else v

    def mac(key: bytes, data: bytes) -> bytes:
        return hmac.new(key, data, hashfunc).digest()

    x = int2octets(d)
    h1 = int2octets(z % n)  # bits2octets(H(m))
    V = b"\x01" * hlen
    K = b"\x00" * hlen
    K = mac(K, V + b"\x00" + x + h1)
    V = mac(K, V)
    K = mac(K, V + b"\x01" + x + h1)
    V = mac(K, V)
    while True:
        T = b""
        while len(T) * 8 < qlen:
            V = mac(K, V)
            T += V
        k = bits2int(T)
        if 1 <= k < n:
            return k
        K = mac(K, V + b"\x00")
        V = mac(K, V)
