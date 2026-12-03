"""Task 6 — Track F F06: leak translator + HNP gate, threaded timing→key."""

from lab.common.curves import load_d1
from lab.track_f.collector import collect
from lab.track_f.translator import identify_leak, to_constraint_and_recover

C = load_d1()["toy32"]


def test_valid_msb_leak_threads_timing_into_recovery():
    # The class bit IS the nonce MSB; timing leaks it; prediction selects the biased subset.
    truth = "01" * 60
    rows = collect("vuln", scale=3000, trials=80, bits=truth)
    leak = identify_leak(rows, truth, claimed_quantity="nonce_msb")
    assert leak["validated"] and leak["quantity"] == "nonce_msb"
    out = to_constraint_and_recover(C, leak, traces=rows, truth_bits=truth)
    assert out["gated"] is False
    assert out["timing_threaded"] is True
    assert out["key_recovery"] == "recovered"
    assert out["biased_selected"] >= 15  # the timing-selected biased subset fed to HNP


def test_mismatched_leak_is_gated_at_detection():
    leak = {"quantity": "inverse_k", "validated": False}
    out = to_constraint_and_recover(C, leak, traces=[], truth_bits="")
    assert out["gated"] is True and out["stage"] == "detection_only"


def test_unpredictable_leak_not_validated():
    truth = "01" * 60
    rows = collect("ct", scale=3000, trials=80, bits=truth)
    leak = identify_leak(rows, truth, claimed_quantity="nonce_msb")
    assert leak["validated"] is False
    assert to_constraint_and_recover(C, leak, traces=rows, truth_bits=truth)["gated"] is True
