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
