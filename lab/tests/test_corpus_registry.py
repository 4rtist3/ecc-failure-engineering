import hashlib
import json
from pathlib import Path

import pytest

from lab.common.hashing import sha256_file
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


def test_committed_registry_matches_corpus():
    """A corpus change that forgets to regenerate registry.json (hashes/sizes) must fail CI."""
    import json

    committed = json.loads((ROOT / "data" / "public-corpus" / "registry.json").read_text())
    fresh = json.loads(json.dumps(build_registry(ROOT)))
    committed.pop("generated_at"), fresh.pop("generated_at")  # wall-clock stamp, not provenance
    assert committed == fresh
