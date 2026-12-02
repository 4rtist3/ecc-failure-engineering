import hashlib
import json

import pytest

from lab.common.curves import TOY17
from lab.common.ec import mul
from lab.common.runner import RunConfig
from lab.evaluator.key_recovery import evaluate_key_recovery

D = 7
CFG = RunConfig("A", "standard", "synthetic", "toy17", 0, 1, 10.0, "x", {})


@pytest.fixture
def dirs(tmp_path):
    pub, truth = tmp_path / "pub", tmp_path / "truth"
    pub.mkdir()
    truth.mkdir()
    Qx, Qy = mul(TOY17, D, TOY17.G)
    (pub / "observations.jsonl").write_text(
        json.dumps({"type": "public_key", "curve": "toy17", "Qx": str(Qx), "Qy": str(Qy)}) + "\n"
    )
    (truth / "key_fingerprint").write_text(hashlib.sha256(str(D).encode()).hexdigest())
    (truth / "public_key.json").write_text(json.dumps({"curve": "toy17", "Qx": str(Qx), "Qy": str(Qy)}))
    return pub, truth


def _cand(pub, content):
    (pub / "candidate.json").write_text(content if isinstance(content, str) else json.dumps(content))


def test_correct_candidate(dirs):
    pub, truth = dirs
    _cand(pub, {"d": str(D)})
    ev = evaluate_key_recovery(pub, truth, CFG)
    assert ev.outcome == "recovered" and ev.verified


def test_wrong_candidate(dirs):
    pub, truth = dirs
    _cand(pub, {"d": str(D + 1)})
    ev = evaluate_key_recovery(pub, truth, CFG)
    assert ev.outcome == "not_recovered" and not ev.verified
    assert ev.detail["reason"] == "dG != Q"


def test_null_candidate(dirs):
    pub, truth = dirs
    _cand(pub, {"d": None})
    assert evaluate_key_recovery(pub, truth, CFG).outcome == "not_recovered"


@pytest.mark.parametrize("content", ["not json", {"d": "-3"}, {"d": "19"}, {"d": "abc"}, {"d": 7}, {}])
def test_malformed_candidate(dirs, content):
    pub, truth = dirs
    _cand(pub, content)
    ev = evaluate_key_recovery(pub, truth, CFG)
    assert ev.outcome == "inconclusive" and not ev.verified


def test_missing_candidate(dirs):
    pub, truth = dirs
    assert evaluate_key_recovery(pub, truth, CFG).outcome == "inconclusive"


def test_candidate_matches_Q_but_not_truth(dirs):
    pub, truth = dirs
    (truth / "key_fingerprint").write_text(hashlib.sha256(b"999").hexdigest())
    _cand(pub, {"d": str(D)})
    ev = evaluate_key_recovery(pub, truth, CFG)
    assert ev.outcome == "inconclusive" and ev.detail["reason"] == "truth_mismatch"


def test_detail_never_contains_d(dirs):
    pub, truth = dirs
    _cand(pub, {"d": str(D + 1)})
    ev = evaluate_key_recovery(pub, truth, CFG)
    assert str(D + 1) not in json.dumps(ev.detail)


def test_q_taken_from_truth_not_public(dirs):
    pub, truth = dirs
    Gx, Gy = TOY17.G
    (pub / "observations.jsonl").write_text(
        json.dumps({"type": "public_key", "curve": "toy17", "Qx": str(Gx), "Qy": str(Gy)}) + "\n"
    )
    _cand(pub, {"d": "1"})
    ev = evaluate_key_recovery(pub, truth, CFG)
    assert ev.outcome == "not_recovered" and not ev.verified
