"""V01/V02 — read-only dashboard + traversal-safe artifact resolver."""

import json
import os
from pathlib import Path

from lab.reporting.dashboard import build_dashboard
from lab.reporting.safe_path import is_safe_rel, resolve_artifact


def _mk_run(runs: Path, run_id: str, status: str):
    d = runs / run_id
    d.mkdir(parents=True)
    (d / "manifest.json").write_text(json.dumps({
        "run_id": run_id, "track": "F", "profile": "standard", "status": status, "outcome": "x"}))
    (d / "metrics.json").write_text("{}")
    return d


def test_resolve_rejects_dotdot(tmp_path):
    runs = tmp_path / "runs"; _mk_run(runs, "A-1", "completed")
    assert resolve_artifact(runs, "A-1", "../../etc/passwd") is None
    assert resolve_artifact(runs, "../..", "metrics.json") is None


def test_resolve_rejects_absolute(tmp_path):
    runs = tmp_path / "runs"; _mk_run(runs, "A-1", "completed")
    assert resolve_artifact(runs, "A-1", "/etc/passwd") is None


def test_resolve_rejects_symlink_escape(tmp_path):
    runs = tmp_path / "runs"; d = _mk_run(runs, "A-1", "completed")
    secret = tmp_path / "secret.txt"; secret.write_text("x")
    link = d / "evil"
    os.symlink(secret, link)
    assert resolve_artifact(runs, "A-1", "evil") is None


def test_resolve_allows_inside(tmp_path):
    runs = tmp_path / "runs"; _mk_run(runs, "A-1", "completed")
    p = resolve_artifact(runs, "A-1", "metrics.json")
    assert p is not None and p.name == "metrics.json" and p.exists()


def test_is_safe_rel():
    assert is_safe_rel("metrics.json") is True
    assert is_safe_rel("../x") is False
    assert is_safe_rel("/abs") is False
    assert is_safe_rel("a/../../b") is False


def test_dashboard_lists_timed_out_run(tmp_path):
    runs = tmp_path / "runs"
    _mk_run(runs, "A-1", "completed")
    _mk_run(runs, "F-2", "timed_out")
    html = build_dashboard(runs)
    assert "F-2" in html and "timed_out" in html
    assert "A-1" in html


def test_dashboard_escapes_html(tmp_path):
    runs = tmp_path / "runs"
    _mk_run(runs, "A-1", "completed")
    # inject an html-ish run_id via manifest
    (runs / "A-1" / "manifest.json").write_text(json.dumps({
        "run_id": "<script>x</script>", "track": "A", "profile": "p", "status": "completed", "outcome": "o"}))
    html = build_dashboard(runs)
    assert "<script>x</script>" not in html
    assert "&lt;script&gt;" in html
