"""Task 4 — Track D ECDH validation oracle (vulnerable vs fixed)."""

import json
from pathlib import Path

from lab.common.ec import mul
from lab.common.invalid_curve import TARGET, small_order_points
from lab.track_d.oracle import _CACHE_LIMIT, EcdhOracle

ROOT = Path(__file__).resolve().parents[2]
D4 = json.loads((ROOT / "data" / "public-corpus" / "D4" / "points.json").read_text())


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


def test_every_d4_point_behaves_as_the_corpus_declares():
    """D4 records, per fixture, what the vulnerable receiver does (`vulnerable_behavior`) and what a
    correct validator does (`validator_result`). The oracle IS the receiver, so both builds must
    match the corpus — otherwise the corpus describes a target the lab does not run."""
    d = 777
    for p in D4["points"]:
        P = None if p["x"] is None else (int(p["x"]), int(p["y"]))
        vulnerable = EcdhOracle(d, validate=False).query(P, d)
        fixed = EcdhOracle(d, validate=True).query(P, d)
        assert vulnerable is (p["vulnerable_behavior"] == "accept"), p["id"]
        assert fixed is (p["validator_result"] == "accept"), p["id"]


def test_infinity_and_out_of_range_are_refused_by_both_builds():
    """Decoder-level rejection: no crash, no accept, in the vulnerable build either."""
    for validate in (False, True):
        orc = EcdhOracle(777, validate=validate)
        assert orc.query(None, 777) is False
        assert orc.query((TARGET.p, 0), 777) is False  # x == p is out of range, not the residue 0


def test_x_only_receiver_accepts_both_signs():
    d = 777
    P, r, _ = small_order_points(50)[0]
    orc = EcdhOracle(d, validate=False, x_only=True)
    assert sorted(g for g in range(r) if orc.query(P, g)) == sorted({d % r, (-d) % r})


def test_shared_point_cache_never_grows_past_its_limit():
    orc = EcdhOracle(777, validate=False)
    for k in range(1, _CACHE_LIMIT + 3):
        orc.query(mul(TARGET, k, TARGET.G), 1)
        assert len(orc._shared) <= _CACHE_LIMIT  # the attacker-supplied key cannot grow the map
