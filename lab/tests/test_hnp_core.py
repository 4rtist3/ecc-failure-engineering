"""Task 1 — HNP core: biased-nonce ECDSA signatures and lattice key recovery."""

from lab.common.curves import load_d1
from lab.common.ec import add, mul
from lab.track_e.hnp import LEAK_MODELS, biased_signatures, recover_msb


def _verifies(c, Q, h, r, s):
    w = pow(s, -1, c.n)
    X = add(c, mul(c, h * w % c.n, c.G), mul(c, r * w % c.n, Q))
    return X is not None and X[0] % c.n == r


def test_biased_signatures_verify_and_in_range():
    c = load_d1()["toy32"]
    d, Q, sigs = biased_signatures(c, count=10, zero_msb_bits=8, seed=1)
    assert mul(c, d, c.G) == Q
    for h, r, s in sigs:
        assert 0 < r < c.n and 0 < s < c.n
        assert _verifies(c, Q, h, r, s)


def test_recover_msb_on_small_curve():
    c = load_d1()["toy32"]
    d, Q, sigs = biased_signatures(c, count=15, zero_msb_bits=8, seed=1)
    found, meta = recover_msb(c, Q, sigs, zero_msb_bits=8)
    assert found == d
    assert meta["lattice_dim"] == 17  # m + 2


def test_recover_fails_with_too_few_signatures():
    c = load_d1()["toy32"]
    _, Q, sigs = biased_signatures(c, count=3, zero_msb_bits=8, seed=2)
    found, _ = recover_msb(c, Q, sigs, zero_msb_bits=8)
    assert found is None


def test_msb_zero_model_registered():
    assert "msb_zero" in LEAK_MODELS
