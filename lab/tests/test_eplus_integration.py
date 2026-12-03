"""Track E+ — E05 sweep with new models, D8 ctf corpus, PuTTY P-521 recentered recovery."""

import json
from pathlib import Path

import pytest

from lab.track_e.ctf_corpus import build as build_ctf
from lab.track_e.experiments.run_e import sweep

ROOT = Path(__file__).resolve().parents[2]


def test_sweep_includes_new_models():
    rows = sweep([1, 2, 3])
    models = {r["config"].get("model", "msb_zero") for r in rows}
    assert "msb_known" in models
    assert "lsb_known" in models
    for r in rows:
        assert "ci_low" in r and "ci_high" in r  # CI kept for every config


def test_ctf_corpus_has_no_secret(tmp_path):
    paths = build_ctf(tmp_path)
    assert paths
    for p in paths:
        obj = json.loads(Path(p).read_text())
        blob = json.dumps(obj)
        assert "private" not in blob.lower()
        assert "\"d\"" not in blob and "nonce" not in blob.lower()
        assert obj.get("public_key") and obj.get("signatures")


@pytest.mark.slow
def test_putty_recovers_p521_recentered():
    from lab.cve.reproductions import putty_p521
    out = putty_p521.attempt()
    assert out["tier"] == "class_synthetic"       # still class-level (not the binary)
    assert out["observed"]["p521_recovered"] is True  # real P-521 key recovery now
    assert out["ok"] is True and out["partial"] is True
