import hashlib
import json
from pathlib import Path

import pytest

from lab.corpus.registry import (
    CORPUS_LABELS,
    build_registry,
    sha256_file,
    write_registry,
)

ROOT = Path(__file__).resolve().parents[2]
LABELS = {"historical", "synthetic", "ctf-style"}


def test_registry_has_all_seven():
    reg = build_registry(ROOT)
    ids = {e["id"] for e in reg["entries"]}
    assert ids == {f"D{i}" for i in range(1, 8)}
    for e in reg["entries"]:
        assert e["label"] in LABELS


def test_sha256_matches_disk():
    reg = build_registry(ROOT)
    d1 = next(e for e in reg["entries"] if e["id"] == "D1")
    art = next(a for a in d1["artifacts"] if a["relative_path"].endswith("D1/curves.json"))
    p = ROOT / art["relative_path"]
    assert art["sha256"] == hashlib.sha256(p.read_bytes()).hexdigest()
    assert art["size"] == p.stat().st_size


def test_label_enum_rejects_unknown():
    assert set(CORPUS_LABELS) == {f"D{i}" for i in range(1, 8)}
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
    assert {e["id"] for e in data["entries"]} == {f"D{i}" for i in range(1, 8)}
