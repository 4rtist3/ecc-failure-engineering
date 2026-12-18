import json
import os
from pathlib import Path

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


DIGEST_A = "sha256:" + "a" * 64
DIGEST_B = "sha256:" + "b" * 64


def test_manifest_records_image_digests(tmp_path, monkeypatch):
    monkeypatch.setenv("DOCKER_IMAGE_DIGEST_API", DIGEST_A)
    monkeypatch.setenv("DOCKER_IMAGE_DIGEST_LAB_RUNNER", DIGEST_B)
    monkeypatch.setenv("DOCKER_IMAGE_DIGEST_EMPTY", "")
    run_dir = _run(tmp_path)
    manifest = json.loads(write_manifest(run_dir, _meta()).read_text())
    assert manifest["images"] == {"api": DIGEST_A, "lab-runner": DIGEST_B}
    assert validate("run-manifest", manifest) == []
    assert verify_manifest(run_dir) == []


def test_manifest_without_digest_env_omits_images(tmp_path, monkeypatch):
    for k in [k for k in os.environ if k.startswith("DOCKER_IMAGE_DIGEST_")]:
        monkeypatch.delenv(k)
    manifest = json.loads(write_manifest(_run(tmp_path), _meta()).read_text())
    assert "images" not in manifest
    assert validate("run-manifest", manifest) == []


def test_aggregate_manifest_records_image_digests(tmp_path, monkeypatch):
    from lab.run_track import write_aggregate_manifest
    monkeypatch.setenv("DOCKER_IMAGE_DIGEST_API", DIGEST_A)
    d = tmp_path / "r"
    d.mkdir()
    mf = write_aggregate_manifest(d, tmp_path, track="D", profile="standard", status="completed",
                                  outcome="blocked", sample_count=1, curve="toy", build="lab")
    assert json.loads(mf.read_text())["images"] == {"api": DIGEST_A}


EVIDENCE = Path(__file__).resolve().parents[2] / "evidence"
_EVIDENCE_NOT_LISTED = {"README.md", "index.json", "extract_evidence.py"}
_EVIDENCE_SECRET_KEYS = {"private_key", "private_scalar", "secret", "secret_key", "seed_secret", "truth",
                         "nonces", "nonce_values", "d_values", "k_values", "d", "k"}


def _secret_keys(obj) -> list[str]:
    found = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in _EVIDENCE_SECRET_KEYS and v is not None and not isinstance(v, bool):
                found.append(str(k))
            found += _secret_keys(v)
    elif isinstance(obj, list):
        for v in obj:
            found += _secret_keys(v)
    return found


def test_committed_evidence_bundle_is_self_consistent():
    """REQ-31: evidence/ holds EDITED copies of real runs — every hash matches, every path is relative to
    the run directory, no file carries a secret, and evidence/index.json lists exactly what is committed."""
    index = json.loads((EVIDENCE / "index.json").read_text())
    assert index["git_commit"] == "unknown" or len(index["git_commit"]) == 40
    listed = {e["path"]: e for e in index["entries"]}
    files = sorted(str(p.relative_to(EVIDENCE)) for p in EVIDENCE.rglob("*")
                   if p.is_file() and p.name not in _EVIDENCE_NOT_LISTED and "__pycache__" not in p.parts)
    assert files == sorted(listed), "index.json phải liệt kê đúng mọi file bằng chứng đã commit"
    for rel, e in listed.items():
        path = EVIDENCE / rel
        assert not Path(rel).is_absolute() and ".." not in Path(rel).parts
        assert sha256_file(path) == e["sha256"] and path.stat().st_size == e["size"]
    manifests = sorted(EVIDENCE.rglob("manifest.json"))
    assert manifests, "bộ bằng chứng phải có run manifest"
    source_commits: set[str] = set()
    for mf_path in manifests:
        mf = json.loads(mf_path.read_text())
        assert validate("run-manifest", mf) == []
        assert verify_manifest(mf_path.parent) == [], f"{mf_path}: artifact trong thư mục run không khớp manifest"
        # REQ-31: bản sao giữ NGUYÊN commit mà run ghi lúc chạy; commit của lần trích xuất chỉ nằm ở index.json
        rel_mf = str(mf_path.relative_to(EVIDENCE))
        assert mf["git_commit"] == "unknown" or len(mf["git_commit"]) == 40, f"{mf_path}: git_commit không hợp lệ"
        src_mf = EVIDENCE.parent / listed[rel_mf]["source"]  # runs/ bị .gitignore nên có thể vắng trên máy kiểm
        if src_mf.is_file():
            assert json.loads(src_mf.read_text())["git_commit"] == mf["git_commit"], (
                f"{mf_path}: bản sao đã đổi git_commit của run nguồn")
        source_commits.add(mf["git_commit"])
        for art in mf["artifacts"]:
            assert not Path(art["relative_path"]).is_absolute()
    assert index["source_runs_git_commit"] in source_commits, (
        "index.source_runs_git_commit phải khớp commit mà manifest nguồn ghi (runner và manifest cùng một phiên)")
    for cyc in sorted(EVIDENCE.glob("cycles/*/cycle.json")):
        data = json.loads(cyc.read_text())
        for side in ("before", "after"):
            rel = data[side]["manifest"]
            assert not Path(rel).is_absolute(), f"{cyc}: {side}.manifest còn đường dẫn tuyệt đối"
            assert (cyc.parent / rel).is_file(), f"{cyc}: {side}.manifest không trỏ tới bản sao trong evidence/"
    for path in sorted(EVIDENCE.rglob("*.json")):
        assert not _secret_keys(json.loads(path.read_text())), f"{path}: có khoá bí mật"
        assert "/home/" not in path.read_text(), f"{path}: còn đường dẫn tuyệt đối của host"
