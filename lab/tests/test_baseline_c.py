"""Task 2 — baseline C: ECDSA key recovery from a reused signing nonce (L07-C)."""

from lab.baselines.nonce_reuse.recover import from_reused_nonce
from lab.common.curves import load_d1
from lab.common.ec import mul

C = load_d1()["toy32"]


def _sig(d, k, h):
    n = C.n
    r = mul(C, k, C.G)[0] % n
    s = pow(k, -1, n) * (h + r * d) % n
    return h, r, s


def test_recover_from_reused_nonce():
    d, k = 12345 % C.n, 6789 % C.n
    Q = mul(C, d, C.G)
    h1, r1, s1 = _sig(d, k, 111)
    h2, r2, s2 = _sig(d, k, 222)
    assert r1 == r2
    rec = from_reused_nonce(C, h1, r1, s1, h2, r2, s2)
    assert rec == d and mul(C, rec, C.G) == Q


def test_distinct_nonce_not_recoverable_by_reuse():
    d = 12345 % C.n
    h1, r1, s1 = _sig(d, 6789 % C.n, 111)
    h2, r2, s2 = _sig(d, 9876 % C.n, 222)  # nonce khác
    assert from_reused_nonce(C, h1, r1, s1, h2, r2, s2) is None


def test_same_message_reuse_is_degenerate_returns_none():
    d, k = 42 % C.n, 777 % C.n
    h, r, s = _sig(d, k, 111)
    assert from_reused_nonce(C, h, r, s, h, r, s) is None  # s1==s2 → chia 0
