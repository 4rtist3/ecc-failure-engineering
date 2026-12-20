"""Baby-step giant-step for ECDLP in a group of order n. Returns (d, group_ops).

`group_ops` chỉ đếm các phép cộng dựng bảng và bước lớn; phép `mul` dựng bước lớn (`m·G`) không được tính.
`d` được trả về mà không kiểm lại `d·G == Q` (khác `pollard_rho`, vốn có kiểm).
"""

from math import isqrt

from lab.common.ec import Curve, Point, add, mul, neg


def bsgs(c: Curve, G: Point, Q: Point, n: int) -> tuple[int | None, int]:
    m = isqrt(n) + 1
    table: dict = {}
    P: Point = None
    ops = 0
    for j in range(m):
        table.setdefault(P, j)
        P = add(c, P, G)
        ops += 1
    step = neg(c, mul(c, m, G))
    gamma = Q
    for i in range(m + 1):
        j = table.get(gamma)
        if j is not None:
            d = (i * m + j) % n
            return d, ops
        gamma = add(c, gamma, step)
        ops += 1
    return None, ops
