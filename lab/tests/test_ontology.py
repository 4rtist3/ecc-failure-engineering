"""Ontology 7.7 — stable IDs and required entities/relations/constraints."""

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
ONT = ROOT / "ontology" / "system.yaml"


def _load():
    return yaml.safe_load(ONT.read_text())


def test_required_entities_present():
    o = _load()
    ids = {e["id"] for e in o["entities"]}
    assert {"User", "Wallet", "SwapOrder", "Signature", "Envelope", "Key", "Receiver", "Verifier",
            "Relayer", "Router", "Pool", "Token", "Transaction", "Receipt", "Experiment",
            "Evidence", "Control", "Deployment", "Service", "Host", "Network", "Policy", "Asset"} <= ids
    assert len(ids) == len(o["entities"])  # no duplicate IDs


def test_key_has_exactly_three_purposes():
    o = _load()
    key = next(e for e in o["entities"] if e["id"] == "Key")
    assert set(key["purposes"]) == {"wallet-signing", "receiver-ecdh", "relayer-gas"}
    assert "one-key-one-purpose" in key["constraints"]


def test_relations_are_typed_and_unique():
    o = _load()
    ids = [r["id"] for r in o["relations"]]
    assert len(ids) == len(set(ids))
    assert all({"id", "from", "to", "type"} <= set(r) for r in o["relations"])


def test_constraints_cover_controls():
    o = _load()
    cids = {c["id"] for c in o["constraints"]}
    assert {"C01", "C02", "C03", "C04"} <= cids
    assert all(c["controls"] for c in o["constraints"])


def test_ontology_has_session_token_and_zones():
    o = _load()
    ents = {e["id"]: e for e in o["entities"]}
    assert "SessionToken" in ents and ents["SessionToken"]["algorithm"] == "ES256"
    assert ents["SessionToken"]["purpose"] == "api-token-signing"
    zones = ents["Zone"]["zones"]
    assert [z["id"] for z in zones] == ["Z1", "Z2", "Z3", "Z4", "Z5"]
    controls = {c["id"]: c for c in o["controls"]}
    assert set(controls) == {"SEC-L01", "SEC-C01", "SEC-E01", "SEC-S01", "SEC-N01", "SEC-F01", "SEC-V01"}
    assert set(ents["Control"]["ids"]) == set(controls)
    # every profile's disabled control is a declared control; standard/fixed disable none
    assert {p["id"]: p["disables"] for p in o["profiles"]} == {
        "standard": [], "fixed": [], "D_missing_validation": ["SEC-C01"], "E_nonce_bias": ["SEC-N01"],
        "F_vulnerable_build": ["SEC-F01"], "G_weak_policy": ["SEC-V01"],
    }
    chain = o["chain"]["steps"]
    assert len(chain) == 9 and chain[0] == "System" and chain[-1] == "Re-test"
    assert set(o["chain"]["tracks"]) == {"D", "E", "F", "G"}
    assert all(len(t) == 9 for t in o["chain"]["tracks"].values())
    assert any(r["type"] == "authenticatesTo" for r in o["relations"])
