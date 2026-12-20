import json
import os
import re
from pathlib import Path

from lab.common.hashing import sha256_file
from lab.common.manifest import MANIFEST_NAME, RunMeta, verify_manifest, write_manifest
from lab.common.schemas import validate

#: Absolute paths whose first component is a place a checkout lives on a host (`/home/…`, `/root/…`,
#: `/Users/…`, `/mnt/…`, `/srv/…`, `/private/…`, `/workspace/…`) or the mount the lab container uses (`/w/…`).
#: `evidence/extract_evidence.py` rewrites the prefixes it knows (`REPO_PREFIXES`) and refuses a string that
#: STARTS with an absolute path; this is the second line of defence and matches ANYWHERE in the text, so a
#: host path written inside a sentence is caught as well (14B-143). JSON pointers (`/receivers/…`) and
#: container-internal paths (`/usr/…`) are not host roots and stay allowed.
HOST_PATH = re.compile(r"(?<![\w./-])/(?:home|root|Users|w|mnt|srv|private|workspace)/[\w.-]")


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
    # the error has to be the one that names the reason: a plain schema error would also make the list
    # non-empty, so `!= []` proved nothing about the path check (14B-142)
    errors = verify_manifest(run_dir)
    assert any("outside run dir" in e for e in errors), errors


def test_rejects_nul_byte_path(tmp_path):
    """A `relative_path` the OS refuses to stat (a NUL byte) must be REPORTED, not raised: the contract of
    `verify_manifest` is a list of problems, and `Path.resolve()` used to blow up in the middle of the loop."""
    run_dir = _run(tmp_path)
    write_manifest(run_dir, _meta())
    m = json.loads((run_dir / MANIFEST_NAME).read_text())
    m["artifacts"][0]["relative_path"] = "a\x00b"
    (run_dir / MANIFEST_NAME).write_text(json.dumps(m))
    errors = verify_manifest(run_dir)
    assert any("invalid path" in e for e in errors), errors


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


def test_runner_manifest_records_git_commit(tmp_path, monkeypatch):
    """The runner's own manifest used to omit `git_commit`, so a run directory was not self-describing."""
    monkeypatch.setenv("GIT_COMMIT", "0" * 40)
    manifest = json.loads(write_manifest(_run(tmp_path), _meta()).read_text())
    assert manifest["git_commit"] == "0" * 40
    assert validate("run-manifest", manifest) == []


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
                                  outcome="blocked", sample_count=1, seed=1, seed_policy="solver_only",
                                  budget_seconds=60.0, curve="toy", build="lab")
    assert json.loads(mf.read_text())["images"] == {"api": DIGEST_A}


EVIDENCE = Path(__file__).resolve().parents[2] / "evidence"
# index.json = chỉ mục bằng chứng; run-index.json = phép chiếu runs/ cho báo cáo; README/extract = meta.
_EVIDENCE_NOT_LISTED = {"README.md", "index.json", "run-index.json", "extract_evidence.py"}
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
        assert not HOST_PATH.search(path.read_text()), f"{path}: còn đường dẫn tuyệt đối của host"


def _extractor():
    """`evidence/extract_evidence.py` itself, so the bundle is checked with the rule set that wrote it."""
    import importlib.util

    spec = importlib.util.spec_from_file_location("extract_evidence", EVIDENCE / "extract_evidence.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _fake_source_run(tmp_path, git_commit: str | None) -> Path:
    """A minimal source run under `tmp_path/runs/…`: one allowed artifact, named repo-relative like a real one."""
    src_dir = tmp_path / "runs" / "track-d" / "20260101T000000Z"
    src_dir.mkdir(parents=True)
    payload = src_dir / "analysis.json"
    payload.write_text(json.dumps({"track": "D", "rows": [{"Q": 1, "rate": 1.0}]}))
    manifest = {
        "run_id": "D-20260101T000000Z-a1b2c3", "track": "D", "profile": "D_missing_validation",
        "source_type": "synthetic", "curve": "toy-p256-shaped", "build": "lab-python", "seed": 1,
        "sample_count": 1, "status": "completed", "outcome": "recovered",
        "created_at": "2026-01-01T00:00:00Z", "budget_seconds": 60.0, "seed_policy": "solver_only",
        "artifacts": [{"artifact_id": "analysis.json",
                       "relative_path": "runs/track-d/20260101T000000Z/analysis.json",
                       "sha256": sha256_file(payload), "size": payload.stat().st_size,
                       "media_type": "application/json"}],
    }
    if git_commit is not None:
        manifest["git_commit"] = git_commit
    (src_dir / "manifest.json").write_text(json.dumps(manifest))
    return src_dir


def _extract_into_tmp(tmp_path, monkeypatch, git_commit: str | None) -> tuple[dict, dict]:
    """Run the real `extract_run` with its ROOT/RUNS/EVIDENCE pointed at `tmp_path` (never the repository)."""
    mod = _extractor()
    src_dir = _fake_source_run(tmp_path, git_commit)
    monkeypatch.setattr(mod, "ROOT", tmp_path)
    monkeypatch.setattr(mod, "RUNS", tmp_path / "runs")
    monkeypatch.setattr(mod, "EVIDENCE", tmp_path / "evidence")
    monkeypatch.setattr(mod, "REPO_PREFIXES", (str(tmp_path), "/w"))
    entries = mod.extract_run(src_dir, "b" * 40)
    copied = json.loads((tmp_path / "evidence" / "track-d" / "20260101T000000Z" / "manifest.json").read_text())
    return copied, next(e for e in entries if e["kind"] == "run-manifest")


def test_extractor_never_overwrites_the_source_runs_git_commit(tmp_path, monkeypatch):
    """REQ-31: the copy keeps the commit the run recorded; the extraction commit is only a fallback.

    The committed-bundle test can compare the two only when `runs/` happens to be on the machine — never in
    CI, where the assertion is skipped — so the property is proven here on a temporary source run, every time.
    """
    copied, entry = _extract_into_tmp(tmp_path, monkeypatch, "a" * 40)
    assert copied["git_commit"] == "a" * 40, "bản sao đã đóng dấu đè lên commit của run nguồn"
    assert validate("run-manifest", copied) == []
    assert "git_commit" not in entry["rewritten"], entry["rewritten"]


def test_extractor_stamps_its_own_commit_only_when_the_run_recorded_none(tmp_path, monkeypatch):
    """The one case the extractor may stamp: a source run that wrote no commit — and it declares it."""
    copied, entry = _extract_into_tmp(tmp_path, monkeypatch, None)
    assert copied["git_commit"] == "b" * 40
    assert "git_commit" in entry["rewritten"], entry["rewritten"]


def test_cve_raw_log_entries_are_what_the_extractor_computes():
    """The `cve-raw-log` entries of `evidence/index.json` ARE `index_cve_raw_logs()` — never hand-typed.

    Wave 14 added two OpenPGP.js stdout files and re-indexed them in place (a full re-extraction needs
    `runs/`, which a clone does not have). The index declares that in `incremental_reindex`; this pins that
    the entries themselves are exactly what the extractor's own function produces — hashes and sizes
    included — so an incremental update cannot drift from what a full re-extraction would write.
    """
    index = json.loads((EVIDENCE / "index.json").read_text())
    listed = [e for e in index["entries"] if e["kind"] == "cve-raw-log"]
    assert listed, "no cve-raw-log entry in the index"
    assert listed == _extractor().index_cve_raw_logs()
    added = (index.get("incremental_reindex") or {}).get("entries") or []
    paths = {e["path"] for e in listed}
    assert all(a in paths for a in added), "an incrementally added entry is not in the index"
    assert index["incremental_reindex"]["scope"] == "cve-raw-log"


def test_committed_evidence_passes_the_extractor_scan():
    """REQ-31: every committed file must pass the extractor's OWN `scan` (secret keys, scalar secrets,
    nonce values, absolute paths) — the key list above is narrower: it never looked at `nonce`, and it
    let a secret key through when its value was null.

    `evidence/index.json` is excluded because the extractor never scans its own index, and `rewritten[]`
    deliberately stores FIELD paths (`/D_missing_validation/run_dir`) that `scan` would read as absolute.
    """
    scan = _extractor().scan
    # the rules the narrower list misses — without these the loop below could pass vacuously
    assert scan({"nonce": 5}, "x") and scan({"private_key": None}, "x") and scan({"k": 1}, "x")
    assert not scan({"nonce": "msb_zero"}, "x")  # a policy NAME is not a nonce value

    checked = 0
    for path in sorted(EVIDENCE.rglob("*.json")):
        if path.name == "index.json":
            continue
        bad = scan(json.loads(path.read_text()), path.name)
        assert bad == [], f"{path}: bản sao vi phạm quy tắc của extractor: {bad}"
        checked += 1
    assert checked > 0, "không có file bằng chứng nào để quét"
