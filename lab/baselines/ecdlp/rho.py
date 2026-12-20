"""Pollard's rho for ECDLP with Pollard's 3-partition walk and Floyd cycle detection.

Returns (d, group_ops); d is verified (d*G == Q) before returning, None if max_steps is hit.

`group_ops` chỉ đếm các phép cộng của bước đi (`_step`): hai phép `mul` dựng điểm khởi đầu và phép `mul`
kiểm `d·G == Q` KHÔNG được tính — cùng quy ước với `bsgs` và `pohlig_hellman.solve`.
"""

import random

from lab.common.ec import Curve, Point, add, mul


def _step(c: Curve, X: Point, a: int, b: int, G: Point, Q: Point, n: int):
    part = 0 if X is None else X[0] % 3
    if part == 0:
        return add(c, X, Q), a, (b + 1) % n
    if part == 1:
        return add(c, X, X), (2 * a) % n, (2 * b) % n
    return add(c, X, G), (a + 1) % n, b


def pollard_rho(c: Curve, G: Point, Q: Point, n: int, seed: int, max_steps: int) -> tuple[int | None, int]:
    rng = random.Random(seed)
    ops = 0
    while ops < max_steps:
        a, b = rng.randrange(n), rng.randrange(n)
        X = add(c, mul(c, a, G), mul(c, b, Q))
        x1, a1, b1 = X, a, b
        x2, a2, b2 = X, a, b
        while ops < max_steps:
            x1, a1, b1 = _step(c, x1, a1, b1, G, Q, n)
            x2, a2, b2 = _step(c, *_step(c, x2, a2, b2, G, Q, n), G, Q, n)
            ops += 3
            if x1 == x2:
                break
        else:
            break
        db = (b2 - b1) % n
        if db == 0:
            continue  # degenerate collision; restart from a new random point
        d = (a1 - a2) * pow(db, -1, n) % n
        if mul(c, d, G) == Q:
            return d, ops
    return None, ops
