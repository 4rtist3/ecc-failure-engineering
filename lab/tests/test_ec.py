from math import isqrt

import pytest
from cryptography.hazmat.primitives.asymmetric import ec as cec

from lab.common.curves import TOY17, count_points, load_d1
from lab.common.ec import add, is_on_curve, mul, neg
from lab.common.numtheory import is_probable_prime

D1 = load_d1()


def test_toy17_order():
    G = TOY17.G
    assert mul(TOY17, 19, G) is None
    for k in range(1, 19):
        assert mul(TOY17, k, G) is not None


def test_add_identity_and_inverse():
    P = mul(TOY17, 7, TOY17.G)
    assert add(TOY17, P, None) == P
    assert add(TOY17, None, P) == P
    assert add(TOY17, P, neg(TOY17, P)) is None


def test_doubling_vertical_tangent():
    # On y^2 = x^3 + 2x + 2 over F_17 the group has prime order 19, so no y = 0 point;
    # use y^2 = x^3 + x over F_5 where (0, 0) has order 2.
    from lab.common.ec import Curve

    c = Curve("f5", 5, 1, 0, (0, 0), 2, 1)
    assert is_on_curve(c, (0, 0))
    assert add(c, (0, 0), (0, 0)) is None


def test_mul_matches_repeated_add():
    acc = None
    for k in range(1, 25):
        acc = add(TOY17, acc, TOY17.G)
        assert mul(TOY17, k, TOY17.G) == acc


def test_count_points_toy17():
    assert count_points(17, 2, 2) == 19


def test_count_points_rejects_large_p():
    with pytest.raises(ValueError):
        count_points(2**22 + 15, 1, 1)


# unsafe-* are deliberately non-prime-order / singular teaching curves (see test_corpus_d1_d6).
@pytest.mark.parametrize("name", sorted(n for n in D1 if not n.startswith("unsafe-")), ids=str)
def test_d1_curves_consistent(name):
    c = D1[name]
    assert is_on_curve(c, c.G)
    assert is_probable_prime(c.n, rounds=32)
    assert abs(c.p + 1 - c.n * c.h) <= 2 * isqrt(c.p) + 2
    if c.p.bit_length() <= 64:
        assert mul(c, c.n, c.G) is None


def test_d1_has_sizes():
    sizes = {c.p.bit_length() for name, c in D1.items() if name.startswith("toy")}
    assert {16, 20, 24, 28, 32} <= sizes
    for bits in (16, 20, 24, 28, 32):
        assert f"toy{bits}" in D1 and D1[f"toy{bits}"].h == 1


@pytest.mark.parametrize(
    "name,curve", [("P-256", cec.SECP256R1()), ("secp256k1", cec.SECP256K1()), ("P-521", cec.SECP521R1())]
)
def test_d1_standard_entries_match_cryptography(name, curve):
    c = D1[name]
    d = 123456789
    nums = cec.derive_private_key(d, curve).public_key().public_numbers()
    assert mul(c, d, c.G) == (nums.x, nums.y)
