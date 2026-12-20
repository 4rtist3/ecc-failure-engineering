import hashlib
import json
from pathlib import Path

import pytest

import lab.corpus.registry as registry_module
from lab.common.schemas import validate
from lab.corpus.registry import (
    CORPUS_LABELS,
    build_registry,
    write_registry,
)

ROOT = Path(__file__).resolve().parents[2]
LABELS = {"historical", "synthetic", "ctf-style"}


def test_registry_covers_d1_to_d8():
    reg = build_registry(ROOT)
    ids = {e["id"] for e in reg["entries"]}
    assert ids == {f"D{i}" for i in range(1, 9)}
    for e in reg["entries"]:
        assert e["label"] in LABELS


def test_every_artifact_hash_matches_disk():
    """Independent re-derivation (plain hashlib) of every committed artifact, not just one file."""
    reg = build_registry(ROOT)
    checked = 0
    for e in reg["entries"]:
        for art in e["artifacts"]:
            p = ROOT / art["relative_path"]
            assert art["sha256"] == hashlib.sha256(p.read_bytes()).hexdigest(), art["relative_path"]
            assert art["size"] == p.stat().st_size, art["relative_path"]
            checked += 1
    assert checked >= 25  # the committed registry: 25 artifacts; a corpus that shrinks must be noticed


def test_label_enum_rejects_unknown():
    assert set(CORPUS_LABELS) == {f"D{i}" for i in range(1, 9)}
    with pytest.raises(ValueError):
        build_registry(ROOT, labels={"D1": ("made-up", "x", "y")})


def test_d7_label_historical():
    reg = build_registry(ROOT)
    d7 = next(e for e in reg["entries"] if e["id"] == "D7")
    assert d7["label"] == "historical"


def test_write_registry_roundtrip(tmp_path):
    # write into a copy root that has the real corpus referenced by absolute scan
    out = write_registry(ROOT, out=tmp_path / "registry.json")
    data = json.loads(out.read_text())
    assert {e["id"] for e in data["entries"]} == {f"D{i}" for i in range(1, 9)}


def test_every_entry_has_artifacts_with_unique_ids():
    """A corpus artifact that vanished must not leave an entry registered with nothing, and `artifact_id`
    must identify exactly one artifact — a missing file used to be skipped silently."""
    reg = build_registry(ROOT)
    for e in reg["entries"]:
        assert e["artifacts"], f"{e['id']} được đăng ký mà không có artifact nào"
        ids = [a["artifact_id"] for a in e["artifacts"]]
        assert len(set(ids)) == len(ids), f"{e['id']} có artifact_id trùng nhau: {ids}"


def test_duplicate_artifact_id_is_rejected(tmp_path, monkeypatch):
    """Two candidate paths with the same stem would silently share an `artifact_id`; the builder refuses."""
    corpus = tmp_path / "corpus"
    (corpus / "D1" / "sub").mkdir(parents=True)
    (corpus / "D1" / "curves.json").write_text("{}")
    (corpus / "D1" / "sub" / "curves.json").write_text("{}")
    monkeypatch.setattr(registry_module, "_ARTIFACTS",
                        {"D1": ["data/public-corpus/D1/curves.json", "data/public-corpus/D1/sub/curves.json"]})
    with pytest.raises(ValueError, match="duplicate artifact_id"):
        build_registry(ROOT, labels={"D1": CORPUS_LABELS["D1"]}, corpus_root=corpus)


def test_write_registry_refuses_a_registry_the_schema_rejects(tmp_path, monkeypatch):
    """The module docstring promises a schema-validated registry: an invalid one must never reach the disk."""
    monkeypatch.setattr(registry_module, "build_registry",
                        lambda root, corpus_root=None: {"generated_at": "x", "entries": [{"id": "D9"}]})
    out = tmp_path / "registry.json"
    with pytest.raises(ValueError, match="corpus-registry"):
        registry_module.write_registry(ROOT, out=out)
    assert not out.exists()


def test_committed_registry_matches_corpus():
    """A corpus change that forgets to regenerate registry.json (hashes/sizes) must fail CI."""
    import json

    committed = json.loads((ROOT / "data" / "public-corpus" / "registry.json").read_text())
    assert validate("corpus-registry", committed) == [], "registry.json đã commit không khớp schema của nó"
    fresh = json.loads(json.dumps(build_registry(ROOT)))
    committed.pop("generated_at"), fresh.pop("generated_at")  # wall-clock stamp, not provenance
    assert committed == fresh
