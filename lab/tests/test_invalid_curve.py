"""Task 1 — CRT and invalid-curve primitives."""

import pytest

from lab.common.curves import count_points
from lab.common.ec import is_on_curve
from lab.common.invalid_curve import (
    TARGET,
    classify_point,
    point_order,
    small_order_points,
)
from lab.common.numtheory import crt, is_probable_prime


def test_crt_combines_coprime_residues():
    assert crt([2, 3, 2], [3, 5, 7]) == (23, 105)


def test_crt_rejects_conflict():
    with pytest.raises(ValueError):
        crt([0, 1], [2, 4])  # x ≡ 0 mod 2 vs x ≡ 1 mod 4 mâu thuẫn


def test_target_is_prime_order_cofactor_one():
    assert TARGET.p < 2**22 and TARGET.h == 1
    assert count_points(TARGET.p, TARGET.a, TARGET.b) == TARGET.n
    assert is_probable_prime(TARGET.n)
    assert is_on_curve(TARGET, TARGET.G)


def test_classify_point_classes():
    assert classify_point(TARGET, None) == "infinity"
    assert classify_point(TARGET, (TARGET.p, 0)) == "out_of_range"
    assert classify_point(TARGET, (0, TARGET.p)) == "out_of_range"
    assert classify_point(TARGET, TARGET.G) == "valid"
    # (1, 256) nằm trên curve cùng p,a nhưng b'=14 ≠ 54, bậc lớn → off_curve
    assert classify_point(TARGET, (1, 256)) == "off_curve"
    # (61610, 45872) nằm trên invalid-curve b'=1, bậc 3 → invalid_subgroup
    assert classify_point(TARGET, (61610, 45872)) == "invalid_subgroup"


def test_small_order_points_have_declared_order():
    pts = small_order_points(max_order=50)
    assert pts, "phải có ít nhất vài điểm bậc nhỏ"
    for P, r, c in pts:
        assert is_on_curve(c, P)
        assert point_order(c, P) == r
        assert r <= 50


def test_crt_product_of_small_orders_exceeds_n():
    pts = small_order_points(max_order=200)
    prod = 1
    for r in {r for _, r, _ in pts}:
        prod *= r
    assert prod > TARGET.n  # đủ moduli coprime để CRT phủ [0, n)
