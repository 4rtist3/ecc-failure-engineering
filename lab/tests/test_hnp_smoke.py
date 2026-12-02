import time

import pytest

from lab.common.curves import load_d1
from lab.common.ec import mul
from lab.spikes.hnp_smoke import biased_signatures, recover_key_hnp


@pytest.mark.slow
def test_hnp_smoke_secp256k1():
    c = load_d1()["secp256k1"]
    d, Q, sigs = biased_signatures(c, count=60, zero_msb_bits=8, seed=2026)
    assert len(sigs) == 60
    t0 = time.monotonic()
    found = recover_key_hnp(c, Q, sigs, zero_msb_bits=8)
    elapsed = time.monotonic() - t0
    assert found is not None
    assert mul(c, found, c.G) == Q
    assert found == d
    assert elapsed < 120


@pytest.mark.slow
def test_hnp_smoke_too_few_signatures_returns_none():
    c = load_d1()["secp256k1"]
    _, Q, sigs = biased_signatures(c, count=20, zero_msb_bits=8, seed=7)
    assert recover_key_hnp(c, Q, sigs, zero_msb_bits=8) is None
