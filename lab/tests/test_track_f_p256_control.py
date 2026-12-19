"""Track F — âm tính đối chứng trên backend P-256 thật (mục 1.b của docs/report/independent-review.md)."""

import json

from lab.common.curves import load_d1
from lab.track_f.environment import calibrated_timer
from lab.track_f.experiments.collect_run import _balanced_bits
from lab.track_f.p256_control import (MODES, bench_meta, collect_p256, compile_bench, nonces_for_bits,
                                      run_control, verify_points, verify_signatures)

C = load_d1()["P-256"]


def test_bench_compiles_and_reports_its_own_clock():
    exe = compile_bench()
    assert exe.exists()
    meta = bench_meta(exe)
    assert meta["curve"].startswith("P-256") and meta["openssl"].startswith("OpenSSL")
    cal = calibrated_timer(exe)
    assert cal["resolution_ns"] > 0 and cal["timer"]


def test_class_bit_is_exactly_the_nonce_msb():
    bits = _balanced_bits(10, seed=3)
    nonces = nonces_for_bits(bits, zero_msb_bits=1, seed=3, curve=C)
    assert len(nonces) == len(bits)
    for b, k in zip(bits, nonces):
        assert 0 < k < C.n
        assert (k >> (C.n.bit_length() - 1)) == int(b)  # top bit == class bit, no exception


def test_ct_backend_agrees_with_an_independent_affine_implementation():
    bits = _balanced_bits(3, seed=5)
    nonces = nonces_for_bits(bits, zero_msb_bits=1, seed=5, curve=C)
    rows = collect_p256("ct", bits, nonces, trials=2)
    assert [r["bit"] for r in rows] == [int(b) for b in bits]
    assert all(r["ns"] > 0 and not r["error"] for r in rows)
    assert verify_points(C, nonces, rows)["ok"] is True
    assert verify_signatures(C, nonces, rows, sample=3)["ok"] is True  # measured x is a usable r


def test_both_backends_compute_the_same_point():
    bits = _balanced_bits(3, seed=7)
    nonces = nonces_for_bits(bits, zero_msb_bits=1, seed=7, curve=C)
    ct = collect_p256("ct", bits, nonces, trials=1)
    nct = collect_p256("nct", bits, nonces, trials=1)
    assert [r["x"] for r in ct] == [r["x"] for r in nct]


def test_constant_time_p256_shows_no_class_signal():
    rep = run_control(n_per_class=15, trials=3, zero_msb_bits_list=(1,), modes=("ct",))
    ct = rep["measurements"][0]["backends"]["ct"]
    assert ct["analysis"]["detected"] is False
    assert ct["analysis"]["sensitivity_limit_ns"] > 0
    assert ct["translator_gate"]["validated"] is False
    assert ct["holdout"]["holdout_labels_used_for_threshold"] is False


def test_naive_p256_reference_is_detected_on_real_arithmetic():
    """Same pipeline, same curve, same nonces — only the implementation is not constant-time.

    The timing is REAL, so the estimator is min-over-`trials`: a single preempted sample must not be
    able to flip a class (with `trials=2` one sample out of 20 did, once, under host load). The claim
    itself is unchanged and stays strict — the reference is detected and every held-out trace is
    classified correctly.
    """
    rep = run_control(n_per_class=10, trials=5, zero_msb_bits_list=(128,), modes=("nct",))
    nct = rep["measurements"][0]["backends"]["nct"]
    assert nct["analysis"]["detected"] is True
    assert nct["holdout"]["accuracy"] == 1.0
    assert nct["translator_gate"]["quantity"] == "nonce_msb"


def test_report_never_carries_a_nonce():
    bits = _balanced_bits(4, seed=11)
    nonces = nonces_for_bits(bits, zero_msb_bits=1, seed=11, curve=C)
    rep = run_control(n_per_class=4, trials=1, zero_msb_bits_list=(1,), modes=("ct",))
    blob = json.dumps(rep)
    for k in nonces:
        assert format(k, "x") not in blob  # the nonce is the secret of this experiment
    assert len(rep["measurements"][0]["nonces_sha256"]) == 64
    assert set(rep["measurements"][0]["backends"]) <= set(MODES)
