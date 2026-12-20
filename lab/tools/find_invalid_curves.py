"""Offline search that fixed lab.common.invalid_curve.TARGET and the smooth invalid curves.

Run: uv run python -m lab.tools.find_invalid_curves
Reproduces: a prime-order toy target over F_p (p ≡ 3 mod 4) and invalid curves (same p, a;
different b) whose smooth order yields small-order points covering [0, n) via CRT.
"""

from lab.common.curves import count_points
from lab.common.ec import Curve, mul
from lab.common.numtheory import is_probable_prime

P, A = 65519, 2  # p ≡ 3 (mod 4)


def _sqrt(v: int) -> int | None:
    r = pow(v % P, (P + 1) // 4, P)
    return r if (r * r) % P == v % P else None


def _factor(n: int) -> dict[int, int]:
    f, d = {}, 2
    while d * d <= n:
        while n % d == 0:
            f[d] = f.get(d, 0) + 1
            n //= d
        d += 1
    if n > 1:
        f[n] = f.get(n, 0) + 1
    return f


def _point_of_order(b: int, r: int):
    order = count_points(P, A, b)
    if order % r:
        return None
    # Generator giữ chỗ (0, 0) không nằm trên curve: mul/add của lab.common.ec chỉ dùng p và a (không kiểm
    # toạ độ), nên an toàn ở đây — đừng gọi is_on_curve/verify trên curve này.
    c = Curve(f"i{b}", P, A, b, (0, 0), order, 1)
    cof = order // r
    for x in range(1, P):
        y = _sqrt((x * x * x + A * x + b) % P)
        if y is None:
            continue
        pt = mul(c, cof, (x, y))
        if pt is not None and mul(c, r, pt) is None:
            return b, pt, order, r
    return None


def main() -> None:
    assert P % 4 == 3 and is_probable_prime(P)
    target = None
    for b in range(1, 400):
        if (4 * A**3 + 27 * b**2) % P == 0:
            continue
        m = count_points(P, A, b)
        if is_probable_prime(m):
            for gx in range(1, P):
                gy = _sqrt((gx**3 + A * gx + b) % P)
                if gy is not None:
                    target = (b, (gx, gy), m)
                    break
        if target:
            break
    if target is None:
        raise RuntimeError(f"no prime-order curve with a point on it found for p={P}, a={A} with b in 1..399")
    b_t, G, n = target
    print(f"TARGET p={P} a={A} b={b_t} G={G} n={n}")
    collected = {}
    for b in range(1, P):
        if b == b_t or (4 * A**3 + 27 * b**2) % P == 0:
            continue
        for r in _factor(count_points(P, A, b)):
            if r % 2 and 3 <= r <= 60 and r not in collected:
                res = _point_of_order(b, r)
                if res:
                    collected[r] = res
        prod = 1
        for r in collected:
            prod *= r
        if prod > n:
            print(f"odd-prime product {prod} > n; curves: {sorted({v[0] for v in collected.values()})}")
            for r in sorted(collected):
                print("  ", collected[r])
            break


if __name__ == "__main__":
    main()
