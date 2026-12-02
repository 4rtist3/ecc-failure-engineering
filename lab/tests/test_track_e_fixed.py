"""Task 7 — Track E E06: fixed signer (deterministic nonce) re-test."""

from lab.common.curves import load_d1
from lab.common.ecdsa import verify
from lab.track_e.experiments.fixed.run_fixed import deterministic_signatures, retest

C = load_d1()["toy32"]


def test_deterministic_signatures_verify():
    d, Q, sigs = deterministic_signatures(C, 10, seed=1)
    for h, r, s in sigs:
        assert verify(C, Q, h, r, s)


def test_fixed_signer_not_recovered_under_assumed_bias():
    out = retest(count=30, zero_msb_bits=8, budget=10.0)
    assert out["outcome"] in {"not_recovered", "inconclusive"}
    assert out["note"] == "no_recovery_in_budget"


def test_fix_does_not_rescue_already_leaked_key():
    out = retest(count=30, zero_msb_bits=8, budget=10.0)
    assert out["old_key_still_exposed"] is True  # vá nonce chỉ chặn rò tương lai
