import json
import os

from lab.common.manifest import MANIFEST_NAME, RunMeta, sha256_file, verify_manifest, write_manifest
from lab.common.schemas import validate


def _meta(run_id="A-20261201T000000Z-a1b2c3"):
    return RunMeta(run_id, "A", "standard", "synthetic", "toy16", "lab-python", 1, 1, "completed", "recovered", 30.0, "solver_only")


def _run(tmp_path):
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    (run_dir / "metrics.json").write_text('{"x": 1}')
    (run_dir / "sub").mkdir()
    (run_dir / "sub" / "observations.jsonl").write_text('{"q": 2}\n')
    return run_dir


def test_roundtrip(tmp_path):
    run_dir = _run(tmp_path)
    path = write_manifest(run_dir, _meta())
    assert path == run_dir / MANIFEST_NAME
    manifest = json.loads(path.read_text())
    assert validate("run-manifest", manifest) == []
    assert [a["relative_path"] for a in manifest["artifacts"]] == ["metrics.json", "sub/observations.jsonl"]
    assert manifest["artifacts"][0]["sha256"] == sha256_file(run_dir / "metrics.json")
    assert verify_manifest(run_dir) == []


def test_detects_modified(tmp_path):
    run_dir = _run(tmp_path)
    write_manifest(run_dir, _meta())
    (run_dir / "metrics.json").write_text('{"x": 2}')
    errors = verify_manifest(run_dir)
    assert any("metrics.json" in e for e in errors)


def test_detects_missing(tmp_path):
    run_dir = _run(tmp_path)
    write_manifest(run_dir, _meta())
    (run_dir / "metrics.json").unlink()
    assert any("missing" in e and "metrics.json" in e for e in verify_manifest(run_dir))


def test_detects_extra_file(tmp_path):
    run_dir = _run(tmp_path)
    write_manifest(run_dir, _meta())
    (run_dir / "planted.txt").write_text("x")
    assert any("unlisted" in e and "planted.txt" in e for e in verify_manifest(run_dir))


def test_rejects_path_escape(tmp_path):
    run_dir = _run(tmp_path)
    (tmp_path / "outside").write_text("secret")
    write_manifest(run_dir, _meta())
    m = json.loads((run_dir / MANIFEST_NAME).read_text())
    m["artifacts"][0]["relative_path"] = "../outside"
    (run_dir / MANIFEST_NAME).write_text(json.dumps(m))
    errors = verify_manifest(run_dir)
    assert any("outside run dir" in e for e in errors)


def test_rejects_absolute_path(tmp_path):
    run_dir = _run(tmp_path)
    write_manifest(run_dir, _meta())
    m = json.loads((run_dir / MANIFEST_NAME).read_text())
    m["artifacts"][0]["relative_path"] = str(tmp_path / "outside")
    (run_dir / MANIFEST_NAME).write_text(json.dumps(m))
    assert verify_manifest(run_dir) != []


def test_rejects_symlink_out(tmp_path):
    run_dir = _run(tmp_path)
    (tmp_path / "outside").write_text("secret")
    os.symlink(tmp_path / "outside", run_dir / "link.json")
    write_manifest(run_dir, _meta())
    assert any("outside run dir" in e for e in verify_manifest(run_dir))


def test_missing_manifest(tmp_path):
    run_dir = _run(tmp_path)
    assert any("manifest" in e for e in verify_manifest(run_dir))
