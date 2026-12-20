"""Baseline C: recover an ECDSA private key from two signatures that reuse one nonce k.

If r1 == r2 the nonce is shared, so s1 − s2 = k^{-1}(h1 − h2) gives k, then d = (s1·k − h1)/r1.
Returns None when the nonces differ (r1 != r2) or the system is degenerate (s1 == s2).

Hàm không nhận Q nên KHÔNG tự kiểm d·G == Q: caller phải kiểm (khác `pohlig_hellman.solve`, vốn kiểm
kết quả CRT trước khi trả về).
"""

from lab.common.ec import Curve


def from_reused_nonce(c: Curve, h1: int, r1: int, s1: int, h2: int, r2: int, s2: int) -> int | None:
    n = c.n
    if r1 != r2 or (s1 - s2) % n == 0 or r1 % n == 0:
        return None
    k = (h1 - h2) * pow((s1 - s2) % n, -1, n) % n
    return (s1 * k - h1) * pow(r1, -1, n) % n
