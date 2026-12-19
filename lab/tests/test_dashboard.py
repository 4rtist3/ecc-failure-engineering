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


def test_dashboard_applies_the_failure_status_class(tmp_path):
    """The `.s-timed_out/.s-failed/.s-cancelled` CSS rules only fire if the status cell carries the class."""
    runs = tmp_path / "runs"
    _mk_run(runs, "A-1", "completed")
    _mk_run(runs, "F-2", "timed_out")
    _mk_run(runs, "F-3", "failed")
    html = build_dashboard(runs)
    body = html.split("<tbody>", 1)[1]
    assert '<td class="s-timed_out">timed_out</td>' in body
    assert '<td class="s-failed">failed</td>' in body
    assert '<td class="s-completed">completed</td>' in body


def test_dashboard_status_class_cannot_break_out_of_the_attribute(tmp_path):
    runs = tmp_path / "runs"
    _mk_run(runs, "A-1", 'completed" onmouseover="x')
    html = build_dashboard(runs)
    assert 'onmouseover="x"' not in html
    assert '<td class="s-completed&quot; onmouseover=&quot;x">completed&quot; onmouseover=&quot;x</td>' in html


def test_dashboard_escapes_html(tmp_path):
    runs = tmp_path / "runs"
    _mk_run(runs, "A-1", "completed")
    # inject an html-ish run_id via manifest
    (runs / "A-1" / "manifest.json").write_text(json.dumps({
        "run_id": "<script>x</script>", "track": "A", "profile": "p", "status": "completed", "outcome": "o"}))
    html = build_dashboard(runs)
    assert "<script>x</script>" not in html
    assert "&lt;script&gt;" in html


def _manifest(**extra) -> dict:
    return {"run_id": "x", "track": "D", "profile": "D_missing_validation", "status": "completed", "outcome": "recovered",
            "sample_count": 1, "created_at": "2026-12-08T00:00:00+00:00", **extra}


def test_bundle_reads_the_manifest_shapes_the_pipeline_really_writes(tmp_path):
    """Shapes copied from real `make cycle` output: (1) a raw run by the generic runner has an evaluator
    outcome but no attack_succeeded; (2) a per-side manifest says it and lists controls.disabled;
    (3) a cycle manifest carries a verdict only. The DApp used to read `controls.disabled_control`,
    a key that never existed, so the "control đã tắt" column was always empty."""
    import json

    from lab.reporting.dashboard import write_lab_bundle

    runs = tmp_path / "runs"
    dirs = {
        "D-raw-vuln": (runs / "D-raw-vuln", dict(run_id="D-raw-vuln")),                                   # recovered
        "D-raw-fix": (runs / "D-raw-fix", dict(run_id="D-raw-fix", profile="fixed", outcome="not_recovered")),
        "side": (runs / "track-d" / "t1", dict(run_id="D-side", profile="D_missing_validation", outcome="recovered",
                                               attack_succeeded=True, controls={"disabled": ["SEC-C01"]})),
        "cycle": (runs / "cycles" / "D-t2", dict(run_id="D-cycle", profile="cycle", outcome="fixed_verified",
                                                 attack_succeeded=None, controls=None)),
        "failed": (runs / "F-t3", dict(run_id="F-failed", track="F", status="failed", outcome="failed")),
        "inconclusive": (runs / "E-t4", dict(run_id="E-inc", track="E", outcome="inconclusive")),
    }
    for _, (d, m) in dirs.items():
        d.mkdir(parents=True)
        (d / "manifest.json").write_text(json.dumps(_manifest(**m)))
    out = write_lab_bundle(runs, tmp_path / "bundle")
    rows = {r["run_id"]: r for r in json.loads(out.read_text())["runs"]}

    assert rows["D-raw-vuln"]["attack_succeeded"] is True, "evaluator outcome 'recovered' = the attack got through"
    assert rows["D-raw-fix"]["attack_succeeded"] is False
    assert rows["D-side"]["attack_succeeded"] is True
    assert rows["D-side"]["disabled_control"] == "SEC-C01"
    assert rows["D-cycle"]["attack_succeeded"] is None and rows["D-cycle"]["outcome"] == "fixed_verified"
    assert rows["D-cycle"]["disabled_control"] is None
    assert rows["F-failed"]["attack_succeeded"] is None, "a failed run decides nothing"
    assert rows["E-inc"]["attack_succeeded"] is None, "inconclusive is not a guess"
    assert set(rows) == {"D-raw-vuln", "D-raw-fix", "D-side", "D-cycle", "F-failed", "E-inc"}


def test_scan_runs_skips_empty_leftover_dirs(tmp_path):
    from lab.reporting.portfolio import scan_runs

    (tmp_path / "cycles" / "20260101T000000Z").mkdir(parents=True)  # no manifest
    (tmp_path / "cycles" / "D-20260101T000001Z").mkdir(parents=True)
    (tmp_path / "cycles" / "D-20260101T000001Z" / "manifest.json").write_text(json.dumps(_manifest()))
    assert [r["run_id"] for r in scan_runs(tmp_path)] == ["x"]
