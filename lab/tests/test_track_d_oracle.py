"""Task 4 — Track D ECDH validation oracle (vulnerable vs fixed)."""

from lab.common.ec import mul
from lab.common.invalid_curve import TARGET, small_order_points
from lab.track_d.oracle import EcdhOracle


def test_vulnerable_leaks_residue_for_small_order_point():
    d = 777
    orc = EcdhOracle(d, validate=False)
    P, r, _ = small_order_points(50)[0]
    hits = [g for g in range(r) if orc.query(P, g)]
    assert hits == [d % r]  # đúng một residue, không ambiguity ±


def test_fixed_rejects_invalid_before_scalar_op():
    orc = EcdhOracle(777, validate=True)
    for P, r, _ in small_order_points(50):
        assert all(orc.query(P, g) is False for g in range(r))


def test_both_accept_honest_valid_path():
    d = 777
    Pv = mul(TARGET, 5, TARGET.G)  # điểm hợp lệ trên TARGET
    for validate in (True, False):
        orc = EcdhOracle(d, validate=validate)
        assert orc.query(Pv, d) is True
        assert orc.query(Pv, d + 1) is False


def test_oracle_query_returns_only_bool():
    orc = EcdhOracle(777, validate=False)
    P = small_order_points(50)[0][0]
    assert all(isinstance(orc.query(P, g), bool) for g in range(3))


def test_oracle_repr_hides_secret():
    assert "777" not in repr(EcdhOracle(777, validate=False))
