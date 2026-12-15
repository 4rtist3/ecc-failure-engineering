"""`lab.cli report` must find what `make cycle` / `make run-track` leave behind.

Regression: the demo script says `make report RUN_ID=<id in runs/cycles/*/>`, but the lookup only
compared the manifest's `run_id` field — and a cycle's manifest has `run_id = <dir>-<hash>` — so the
documented command always answered "run not found"."""

import json
from pathlib import Path
import subprocess
import sys

from lab.common.environment import REPO_ROOT


def _report(tmp_path: Path, run_id: str) -> tuple[int, dict]:
    proc = subprocess.run(
        [sys.executable, "-m", "lab.cli", "report", "--run-id", run_id, "--runs-root", str(tmp_path)],
        cwd=REPO_ROOT, capture_output=True, text=True,
    )
    return proc.returncode, json.loads(proc.stdout)


def _cycle(root: Path, name="D-20260101T000000Z") -> Path:
    d = root / "cycles" / name
    d.mkdir(parents=True)
    (d / "manifest.json").write_text(json.dumps({"run_id": f"{name}-f60eb2", "track": "D", "profile": "cycle"}))
    (d / "cycle.json").write_text(json.dumps({"track": "D", "verdict": "fixed_verified"}))
    return d


def _run(root: Path, run_id="E-20260101T000001Z-abc") -> Path:
    d = root / "track-e" / "20260101T000001Z"
    d.mkdir(parents=True)
    (d / "manifest.json").write_text(json.dumps({"run_id": run_id, "track": "E"}))
    (d / "sweep.json").write_text(json.dumps({"rows": []}))
    return d


def test_report_finds_a_cycle_by_its_directory_name(tmp_path):
    _cycle(tmp_path)
    code, out = _report(tmp_path, "D-20260101T000000Z")
    assert code == 0, out
    assert out["cycle"]["verdict"] == "fixed_verified"
    assert out["manifest"]["profile"] == "cycle"
    assert out["path"] == str(tmp_path / "cycles" / "D-20260101T000000Z")


def test_report_finds_a_single_run_by_manifest_run_id(tmp_path):
    _run(tmp_path)
    code, out = _report(tmp_path, "E-20260101T000001Z-abc")
    assert code == 0, out
    assert out["sweep"] == {"rows": []}


def test_report_unknown_id_is_an_error_with_json(tmp_path):
    _cycle(tmp_path)
    code, out = _report(tmp_path, "nope")
    assert code == 1
    assert out == {"error": "run not found", "run_id": "nope"}


def test_report_refuses_an_ambiguous_id(tmp_path):
    _cycle(tmp_path, "D-20260101T000000Z")
    _cycle(tmp_path, "D-20260101T000000Z-9")
    # Same directory name under another parent → two manifests claim the id.
    d = tmp_path / "cycles" / "other" / "D-20260101T000000Z"
    d.parent.mkdir()
    d.mkdir()
    (d / "manifest.json").write_text(json.dumps({"run_id": "x"}))
    proc = subprocess.run(
        [sys.executable, "-m", "lab.cli", "report", "--run-id", "D-20260101T000000Z", "--runs-root", str(tmp_path)],
        cwd=REPO_ROOT, capture_output=True, text=True,
    )
    assert proc.returncode != 0
    assert "ambiguous" in (proc.stderr + proc.stdout)
