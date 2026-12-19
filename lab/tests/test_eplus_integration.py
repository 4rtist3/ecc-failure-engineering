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


def _keys(o):
    if isinstance(o, dict):
        for k, v in o.items():
            yield k
            yield from _keys(v)
    elif isinstance(o, list):
        for v in o:
            yield from _keys(v)


def test_ctf_corpus_has_no_secret(tmp_path):
    """No key material in a published ctf-style file.

    Checked by KEY NAME, not by substring: a provenance sentence may legitimately say "the private key
    and the nonces are never published", and the old `"private" not in blob` / `"nonce" not in blob`
    assertions rejected that sentence as if it were a leak. A leak is a field that carries the value —
    `d`, `k`, `nonce(s)`, `private_key`, `secret`, `state`, `seed` — and that is what is forbidden here.
    """
    paths = build_ctf(tmp_path)
    assert paths
    for p in paths:
        obj = json.loads(Path(p).read_text())
        for key in _keys(obj):
            assert key not in {"d", "k", "nonce", "nonces", "private_key", "secret", "state", "seed"}, (p.name, key)
            assert "private" not in key.lower() and "secret" not in key.lower(), (p.name, key)
        assert obj.get("public_key") and obj.get("signatures")


@pytest.mark.slow
def test_putty_recovers_p521_recentered():
    from lab.cve.reproductions import putty_p521
    out = putty_p521.attempt()
    assert out["tier"] == "class_synthetic"       # still class-level (not the binary)
    assert out["observed"]["p521_recovered"] is True  # real P-521 key recovery now
    assert out["ok"] is True and out["partial"] is True


def test_putty_status_robust_to_recovery_miss():
    # PuTTY's dossier status must stay partially_reproduced (bias class reproduced) even if the
    # marginal P-521 recovery misses on some host — it must NOT silently become "blocked".
    from lab.cve.catalog import CATALOG
    from lab.cve.dossier import make_dossier
    from lab.cve.run_h import _evidence_for
    meta = next(m for m in CATALOG if m.cve == "CVE-2024-31497")
    att = {"tier": "class_synthetic", "ok": True, "partial": True,
           "observed": {"p521_bias_signatures": 80, "p521_recovered": False}}
    d = make_dossier(meta, attempt=att, evidence=_evidence_for(meta.cve, att))
    assert d["status"] == "partially_reproduced"


def test_putty_ok_is_bias_not_recovery():
    # ok reflects the deterministic bias reproduction, not the lattice convergence.
    from lab.cve.reproductions import putty_p521
    out = putty_p521.attempt(p521_count=80, seed=20240415)
    assert out["ok"] is True           # bias class reproduced (deterministic)
    assert "p521_recovered" in out["observed"]


def test_d8_instances_are_solvable():
    # Every shipped D8 challenge must actually be recoverable (found is not None => dG==Q).
    import json
    from lab.common.curves import load_d1
    from lab.track_e.leak_models import recover_lsb_known, recover_msb_known, recover_window
    from lab.track_e.linear_nonce import recover_linear
    c = load_d1()["secp256k1"]
    base = ROOT / "data" / "public-corpus" / "D8"

    def Q(o):
        return (int(o["public_key"]["x"]), int(o["public_key"]["y"]))

    def sigs(o):
        return [(int(s["h"]), int(s["r"]), int(s["s"])) for s in o["signatures"]]

    o = json.loads((base / "msb_known.json").read_text())
    f, _ = recover_msb_known(c, Q(o), sigs(o), [int(v) for v in o["known_vals"]], o["known_bits"])
    assert f is not None

    o = json.loads((base / "lsb_known.json").read_text())
    f, _ = recover_lsb_known(c, Q(o), sigs(o), [int(v) for v in o["known_vals"]], o["known_bits"])
    assert f is not None

    o = json.loads((base / "window.json").read_text())
    f, _ = recover_window(c, Q(o), sigs(o), [int(v) for v in o["high_vals"]], o["high_bits"],
                          [int(v) for v in o["low_vals"]], o["low_bits"])
    assert f is not None

    o = json.loads((base / "linear.json").read_text())
    ss = sigs(o)
    f, _ = recover_linear(c, Q(o), ss[0], ss[1], int(o["A"]), int(o["C"]))
    assert f is not None
