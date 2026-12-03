"""Track E+ — linear nonce relation k1 = A*k0 + C (known A,C): closed-form algebraic recovery."""

from lab.common.curves import load_d1
from lab.track_e.linear_nonce import recover_linear, sign_linear


def test_linear_recovers():
    c = load_d1()["secp256k1"]
    A, C = 6364136223846793005, 1442695040888963407  # known LCG-style params
    d, Q, sigs, _ = sign_linear(c, A, C, seed=11)
    found, meta = recover_linear(c, Q, sigs[0], sigs[1], A, C)
    assert found == d
    assert "algebraic" in meta["method"]


def test_linear_wrong_params_fail():
    c = load_d1()["secp256k1"]
    A, C = 6364136223846793005, 1442695040888963407
    d, Q, sigs, _ = sign_linear(c, A, C, seed=11)
    found, _ = recover_linear(c, Q, sigs[0], sigs[1], A + 1, C)  # wrong A
    assert found != d
    assert found is None


def test_meta_marks_algebraic():
    c = load_d1()["secp256k1"]
    d, Q, sigs, _ = sign_linear(c, 3, 5, seed=2)
    _, meta = recover_linear(c, Q, sigs[0], sigs[1], 3, 5)
    assert "not lattice" in meta["method"].lower()
