"""Task 5 — Track E evaluator: dG==Q, fingerprint, and a holdout signature cross-check."""

import json

from lab.common.curves import load_d1
from lab.common.ec import mul
from lab.common.hashing import key_fingerprint
from lab.common.runner import RunConfig
from lab.track_e.evaluator.hnp_eval import evaluate_hnp

C = load_d1()["toy32"]


def _setup(tmp_path, truth_d, cand_d):
    truth = tmp_path / "truth"
    pub = tmp_path / "pub"
    truth.mkdir()
    pub.mkdir()
    Q = mul(C, truth_d, C.G)
    (truth / "public_key.json").write_text(json.dumps({"curve": C.name, "Qx": str(Q[0]), "Qy": str(Q[1])}))
    (truth / "key_fingerprint").write_text(key_fingerprint(truth_d))
    (pub / "candidate.json").write_text(json.dumps({"d": None if cand_d is None else str(cand_d)}))
    cfg = RunConfig("E", "biased", "synthetic", "toy32", 1, 20, 60.0, "x")
    return pub, truth, cfg


def test_evaluator_confirms_recovered_key(tmp_path):
    pub, truth, cfg = _setup(tmp_path, 4242, 4242)
    ev = evaluate_hnp(pub, truth, cfg)
    assert ev.outcome == "recovered" and ev.verified
    assert ev.detail.get("holdout") == "verified"


def test_evaluator_rejects_wrong_candidate(tmp_path):
    pub, truth, cfg = _setup(tmp_path, 4242, 4243)  # candidate sai
    ev = evaluate_hnp(pub, truth, cfg)
    assert ev.outcome == "not_recovered" and not ev.verified


def test_evaluator_inconclusive_when_no_candidate(tmp_path):
    pub, truth, cfg = _setup(tmp_path, 4242, None)
    ev = evaluate_hnp(pub, truth, cfg)
    assert ev.outcome == "not_recovered"
