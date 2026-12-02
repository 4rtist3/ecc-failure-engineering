"""Task 3 — Track E generator: biased ECDSA corpus (D3) + secure control."""

import json

from lab.track_e.generator.target import EcdsaNonceTarget


def _prep(profile, tmp_path, bits=8, count=15):
    truth = tmp_path / "truth"
    run = tmp_path / "run"
    truth.mkdir()
    run.mkdir()
    t = EcdsaNonceTarget(profile)
    t.prepare({"curve": "toy32", "sample_count": count, "seed": 1, "params": {"zero_msb_bits": bits}}, truth)
    t.execute(run)
    return t, truth, run


def test_biased_profile_signatures_and_constraints(tmp_path):
    t, truth, run = _prep("biased", tmp_path)
    obs = [json.loads(l) for l in (run / "observations.jsonl").read_text().splitlines()]
    assert sum(o["type"] == "signature" for o in obs) == 15
    assert sum(o["type"] == "public_key" for o in obs) == 1
    assert t.collect()["leak_model"] == "msb_zero"
    assert t.collect()["zero_msb_bits"] == 8


def test_truth_holds_key_public_has_no_key(tmp_path):
    t, truth, run = _prep("biased", tmp_path)
    truth_d = (truth / "private_key").read_text().strip()
    assert "private_key" in [p.name for p in truth.iterdir()]
    assert truth_d not in (run / "observations.jsonl").read_text()


def test_secure_profile_has_no_exploitable_bias(tmp_path):
    t, truth, run = _prep("secure", tmp_path, bits=8)  # bits bị ép về 0 cho secure
    assert t.collect()["zero_msb_bits"] == 0
    assert t.collect()["leak_model"] == "none"
