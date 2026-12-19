"""Corpus label honesty (D3 ground-truth claim, D3 control labels, D5 CVE tag).

The D3 generators commit their seeds in `lab/corpus/d3_signatures.py`, so the artifact may only
claim that the key/nonce VALUES are withheld. The D3 nonce-reuse set is a successful closed-form
recovery, so it is a positive control, not a negative one — the recovery itself is asserted in
lab/tests/test_corpus_d1_d6.py. The D5 CVE tag names node-forge's Ed25519 missing S<L check and
therefore belongs only to the Ed25519 non-canonical fixture.
"""

import json
from pathlib import Path

from lab.corpus.d3_signatures import (CONTROL_SETS, GROUND_TRUTH, SETS, build_nonce_reuse_control,
                                      build_rfc6979_control, build_set)
from lab.corpus.d5_verification import build_d5_fixtures

ROOT = Path(__file__).resolve().parents[2]
D3 = json.loads((ROOT / "data/public-corpus/D3/biased-signatures.json").read_text())
D5 = json.loads((ROOT / "data/public-corpus/D5/verification.json").read_text())


def _sets() -> dict:
    return {s["set_id"]: s for s in D3["sets"]}


def test_d3_ground_truth_never_claims_the_seed_is_withheld():
    """The seeds are committed in the generator, so no emitted claim may say the seed is unpublished."""
    emitted = [build_set(*SETS[1]), build_rfc6979_control(), build_nonce_reuse_control()]
    assert len(D3["sets"]) == 4
    for s in emitted + D3["sets"]:
        gt = s["ground_truth"]
        assert "seed" in gt.lower() and "committed" in gt.lower(), s["set_id"]
        assert "not published" not in gt.lower(), s["set_id"]
    assert build_set(*SETS[1])["ground_truth"] == GROUND_TRUTH


def test_d3_toy32_set_is_not_labelled_as_a_p521_putty_case():
    toy = _sets()["D3-toy32-msb8-40"]
    assert toy["curve"] == "toy32"
    assert "P-521" not in toy["source_label"] and "toy32" in toy["source_label"]
    p521 = _sets()["D3-p521-msb9-80"]
    assert p521["curve"] == "P-521"
    assert p521["source_label"] == "synthetic (class-level PuTTY P-521 bias; not a historical PuTTY build)"


def test_d3_only_the_rfc6979_set_is_a_negative_control():
    neg = _sets()["D3-rfc6979-toy32-40"]
    reuse = _sets()["D3-nonce-reuse-toy32-2"]
    assert neg["control"] == "negative_no_bias_rfc6979"
    assert reuse["control"] == "positive_algebraic_nonce_reuse"
    assert "negative" not in reuse["control"] and "negative" not in reuse["source_label"].lower()
    assert "positive" in reuse["source_label"].lower()
    # "negative control" wording survives only on the genuine negative control
    for s in D3["sets"]:
        assert ("negative control" in json.dumps(s).lower()) is (s["set_id"] == "D3-rfc6979-toy32-40"), s["set_id"]
    assert set(CONTROL_SETS) == {"D3-rfc6979-toy32-40", "D3-nonce-reuse-toy32-2"}
    assert "negative control (RFC 6979" in D3["description"]
    assert "positive algebraic control (nonce reuse)" in D3["description"]


def test_d5_cve_tag_only_on_the_ed25519_non_canonical_fixture():
    fx = {f["id"]: f for f in build_d5_fixtures()}
    assert fx["G-malleable-0"]["scheme"] == "secp256k1"
    assert fx["G-malleable-0"]["cve_tag"] is None
    assert [i for i, f in fx.items() if f["cve_tag"]] == ["G-ed25519-noncanon-0"]
    # committed artifact (regenerate with `python -m lab.corpus.d5_verification`)
    assert [f["id"] for f in D5["fixtures"] if f["cve_tag"]] == ["G-ed25519-noncanon-0"]
    assert {r["fixture_id"] for r in D5["matrix"] if r["cve_tag"]} == {"G-ed25519-noncanon-0"}
