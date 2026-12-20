"""D8 — low-entropy / weak-PRNG instances (independent-review item 1.b).

Guards three things about the D8 corpus:
  * the four ctf-style files written by `lab/track_e/ctf_corpus.py` keep their shape;
  * the new low-entropy/PRNG instances publish public material only (no key, no nonce, no seed);
  * the positive instances are recovered by the EXISTING solver and the negative controls are not.
"""

import json
from pathlib import Path

from lab.common.curves import load_d1
from lab.common.ec import is_on_curve, mul
from lab.common.ecdsa import verify as ecdsa_verify
from lab.corpus.d8_low_entropy import INSTANCES, OUT_DIR, build_instance
from lab.track_e.leak_models import recover_msb_known

ROOT = Path(__file__).resolve().parents[2]
D8 = ROOT / "data" / "public-corpus" / "D8"
CURVE = load_d1()["secp256k1"]
NB = CURVE.n.bit_length()

#: shape of the pre-existing ctf-style files: stem -> (keys, signature count)
PROVENANCE = {"source_type", "source_label", "ground_truth"}
EXISTING = {
    "msb_known": ({"model", "curve", "public_key", "known_bits", "known_vals", "signatures", *PROVENANCE}, 48),
    "lsb_known": ({"model", "curve", "public_key", "known_bits", "known_vals", "signatures", *PROVENANCE}, 48),
    "window": ({"model", "curve", "public_key", "high_bits", "low_bits", "high_vals", "low_vals", "signatures",
                *PROVENANCE}, 14),
    "linear": ({"model", "curve", "public_key", "A", "C", "signatures", *PROVENANCE}, 2),
}
REQUIRED_PUBLIC = {"model", "curve", "source_type", "source_label", "public_key", "nonce_bits", "prng",
                   "signatures", "expected_solver_outcome", "ground_truth"}


def _load(stem: str) -> dict:
    return json.loads((D8 / f"{stem}.json").read_text())


def _sigs(doc: dict) -> list[tuple[int, int, int]]:
    return [(int(s["h"]), int(s["r"]), int(s["s"])) for s in doc["signatures"]]


def _pub(doc: dict) -> tuple[int, int]:
    return int(doc["public_key"]["x"]), int(doc["public_key"]["y"])


def _solve(doc: dict, nonce_bits: int):
    """Run the existing HNP solver on the published material only."""
    sigs = _sigs(doc)
    return recover_msb_known(CURVE, _pub(doc), sigs, [0] * len(sigs), NB - nonce_bits)


def _walk(o):
    if isinstance(o, dict):
        for k, v in o.items():
            yield k, v
            yield from _walk(v)
    elif isinstance(o, list):
        for v in o:
            yield from _walk(v)


def test_existing_ctf_instances_keep_their_shape():
    for stem, (keys, count) in EXISTING.items():
        doc = _load(stem)
        assert set(doc) == keys, stem
        assert len(doc["signatures"]) == count, stem
        assert doc["model"] == stem


def test_new_instances_are_published_and_wellformed():
    assert {s.stem for s in INSTANCES} == {p.stem for p in sorted(D8.glob("*.json"))} - set(EXISTING)
    for spec in INSTANCES:
        doc = _load(spec.stem)
        assert REQUIRED_PUBLIC <= set(doc), spec.stem
        assert doc["model"] == spec.model and doc["curve"] == CURVE.name
        assert doc["nonce_bits"] == spec.nonce_bits
        assert len(doc["signatures"]) == spec.count
        Q = _pub(doc)
        assert is_on_curve(CURVE, Q)
        for h, r, s in _sigs(doc):
            assert ecdsa_verify(CURVE, Q, h, r, s)  # every published signature really verifies


def test_new_instances_leak_no_key_nonce_or_seed():
    for spec in INSTANCES:
        doc = _load(spec.stem)
        _public, truth = build_instance(spec)  # truth exists in memory only
        for key, _value in _walk(doc):
            assert "seed" not in key.lower() and "private" not in key.lower(), (spec.stem, key)
            assert key not in ("d", "k", "nonce", "nonces", "secret", "state"), (spec.stem, key)
        values = {str(v) for _key, v in _walk(doc) if isinstance(v, (str, int))}
        assert str(truth["d"]) not in values, spec.stem
        assert not {str(k) for k in truth["nonces"]} & values, spec.stem
        assert str(truth["seed"]) not in values, spec.stem
        assert "withheld" in doc["ground_truth"]


def test_positive_instances_are_recovered_by_the_existing_solver():
    positives = [s for s in INSTANCES if s.expected == "recovered"]
    assert len(positives) >= 3
    for spec in positives:
        doc = _load(spec.stem)
        assert spec.nonce_bits <= 64, spec  # a genuinely low-entropy nonce, not a 250-bit one
        d, meta = _solve(doc, spec.nonce_bits)
        assert d is not None and mul(CURVE, d, CURVE.G) == _pub(doc), spec.stem
        assert meta["recentered"] and meta["reductions"] == "LLL"


def test_negative_controls_are_not_recovered():
    controls = [s for s in INSTANCES if s.expected == "no_recovery"]
    assert controls, "the corpus needs at least one instance the solver must fail on"
    for spec in controls:
        doc = _load(spec.stem)
        assert spec.control and doc["control"] == spec.control
        assert spec.nonce_bits == NB  # full-width nonce: the leak assumption is false
        d, _meta = _solve(doc, spec.nonce_bits)
        assert d is None, spec.stem
        # even an attacker who wrongly assumes a 32-bit nonce gets nothing back
        d_false, _meta = _solve(doc, 32)
        assert d_false is None, spec.stem


def test_committed_files_match_the_generator():
    for spec in INSTANCES:
        public, _truth = build_instance(spec)
        assert public == _load(spec.stem), spec.stem  # deterministic, and no silent drift


def test_every_d8_file_is_in_the_registry():
    reg = json.loads((ROOT / "data/public-corpus/registry.json").read_text())
    d8 = next(e for e in reg["entries"] if e["id"] == "D8")
    listed = {a["relative_path"] for a in d8["artifacts"]}
    for path in sorted(D8.glob("*.json")):
        assert str(path.relative_to(ROOT)) in listed, path.name


def test_out_dir_is_the_public_d8_directory():
    assert OUT_DIR == D8


def test_every_d8_file_carries_provenance_and_no_key_material():
    """All nine files, not only the five generated by d8_low_entropy.py."""
    for path in sorted(D8.glob("*.json")):
        doc = json.loads(path.read_text())
        assert PROVENANCE <= set(doc), path.name
        assert doc["source_type"] in {"ctf-style", "synthetic"}, path.name
        assert doc["source_label"] and "withheld" in doc["ground_truth"], path.name
        for key, _value in _walk(doc):
            assert key not in ("d", "k", "nonce", "nonces", "secret", "state", "private_key"), (path.name, key)


def test_ground_truth_wording_is_the_shared_one_in_every_file():
    """`lab/common/provenance.py` defines the claim once: no D8 file may carry another spelling of it (a
    substring check passes for any rewording), and each file must name the generator that really wrote it."""
    from lab.common.provenance import D8_GROUND_TRUTH

    expected = {stem: "lab/track_e/ctf_corpus.py" for stem in EXISTING}
    expected |= {spec.stem: "lab/corpus/d8_low_entropy.py" for spec in INSTANCES}
    assert set(expected) == {p.stem for p in sorted(D8.glob("*.json"))}, "D8 có file không thuộc generator nào"
    for stem, module in expected.items():
        assert _load(stem)["ground_truth"] == D8_GROUND_TRUTH.format(module=module), stem


def test_committed_ctf_files_match_the_generator(tmp_path):
    from lab.track_e.ctf_corpus import build

    for path in build(tmp_path):
        assert json.loads(path.read_text()) == _load(path.stem), path.stem  # deterministic, no silent drift
