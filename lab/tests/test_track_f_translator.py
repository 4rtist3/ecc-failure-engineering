"""Task 6 — Track F F06: leak translator + HNP gate."""

from lab.common.curves import load_d1
from lab.track_f.collector import collect
from lab.track_f.translator import identify_leak, to_constraint_and_recover

C = load_d1()["toy32"]


def test_valid_msb_leak_gates_open_and_recovers():
    # vuln traces where the class bit IS the nonce MSB (synthetic) -> timing predicts it.
    bits = "01" * 60
    rows = collect("vuln", scale=3000, trials=80, bits=bits)
    leak = identify_leak(rows, bits, claimed_quantity="nonce_msb")
    assert leak["validated"] and leak["quantity"] == "nonce_msb"
    out = to_constraint_and_recover(C, leak, budget=60)
    assert out["gated"] is False and out["key_recovery"] == "recovered"


def test_mismatched_leak_is_gated_at_detection():
    leak = {"quantity": "inverse_k", "validated": False}
    out = to_constraint_and_recover(C, leak, budget=60)
    assert out["gated"] is True and out["stage"] == "detection_only"


def test_unpredictable_leak_not_validated():
    # constant-time traces -> timing does not predict the bit -> not validated.
    bits = "01" * 60
    rows = collect("ct", scale=3000, trials=80, bits=bits)
    leak = identify_leak(rows, bits, claimed_quantity="nonce_msb")
    assert leak["validated"] is False
    assert to_constraint_and_recover(C, leak, budget=60)["gated"] is True
