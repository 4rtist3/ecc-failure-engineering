"""L06 full — portfolio reproducibility report aggregated from real run/dossier artifacts."""

import json
from pathlib import Path

from lab.reporting.portfolio import (
    build_report,
    cve_summary,
    scan_runs,
    track_summary,
)

ROOT = Path(__file__).resolve().parents[2]


def _mk_run(runs: Path, run_id: str, track: str, status: str, outcome: str, extra_file=None):
    d = runs / run_id
    d.mkdir(parents=True)
    (d / "manifest.json").write_text(json.dumps({
        "run_id": run_id, "track": track, "profile": "standard",
        "source_type": "synthetic", "status": status, "outcome": outcome,
    }))
    if extra_file:
        (d / extra_file[0]).write_text(extra_file[1])


def test_scan_runs_includes_non_completed(tmp_path):
    runs = tmp_path / "runs"
    _mk_run(runs, "A-1", "A", "completed", "recovered")
    _mk_run(runs, "F-2", "F", "timed_out", "inconclusive")
    _mk_run(runs, "nope", "", "", "")  # no manifest written? -> has manifest; test skip of dirs w/o manifest
    (runs / "garbage").mkdir()
    got = {r["run_id"]: r["status"] for r in scan_runs(runs)}
    assert got["A-1"] == "completed"
    assert got["F-2"] == "timed_out"
    assert "garbage" not in got  # directory without manifest.json is skipped


def test_track_summary_counts(tmp_path):
    runs = tmp_path / "runs"
    _mk_run(runs, "A-1", "A", "completed", "recovered")
    _mk_run(runs, "A-2", "A", "completed", "not_recovered")
    _mk_run(runs, "F-1", "F", "timed_out", "inconclusive")
    s = track_summary(scan_runs(runs))
    assert s["A"]["completed"] == 2
    assert s["F"]["timed_out"] == 1


def test_cve_summary_matches_real_d7():
    s = cve_summary(ROOT / "data" / "public-corpus" / "D7")
    assert sum(s.values()) == 7
    assert s.get("reproduced", 0) == 2


def test_build_report_sections_and_no_secret(tmp_path):
    runs = tmp_path / "runs"
    _mk_run(runs, "A-1", "A", "completed", "recovered",
            extra_file=("observations.jsonl", '{"leak":"SECRET_PRIVATE_KEY_123"}\n'))
    _mk_run(runs, "F-1", "F", "timed_out", "inconclusive")
    text = build_report(scan_runs(runs), ROOT / "data" / "public-corpus" / "D7",
                        ROOT / "data" / "public-corpus" / "registry.json")
    assert "## Runs" in text and "## CVE" in text and "## Corpus" in text
    assert "timed_out" in text  # failed/timed_out runs are shown (UI10)
    assert "SECRET_PRIVATE_KEY_123" not in text  # aggregator never surfaces raw observation payloads


def test_run_index_round_trips_the_same_rows_as_a_live_scan(tmp_path):
    """The committed index is the bridge that lets the report be rebuilt without `runs/`."""
    from lab.reporting.portfolio import load_run_index, write_run_index

    runs = tmp_path / "runs"
    _mk_run(runs, "A-1", "A", "completed", "recovered")
    _mk_run(runs, "F-2", "F", "timed_out", "inconclusive")
    out = tmp_path / "evidence" / "run-index.json"
    doc = write_run_index(runs, out, git_commit="0" * 40)
    assert doc["count"] == 2
    assert load_run_index(out) == scan_runs(runs)
    assert load_run_index(tmp_path / "nope.json") is None


def test_committed_run_index_matches_the_live_runs_when_they_are_present():
    """Guards against a stale committed index: while `runs/` is still on the measuring host, the two agree."""
    from lab.reporting.portfolio import RUN_INDEX, load_run_index

    committed = load_run_index(ROOT / RUN_INDEX)
    assert committed, "evidence/run-index.json phải được commit"
    live = scan_runs(ROOT / "runs")
    if live:  # a clean clone has no runs/ — then the index is the only source and there is nothing to compare
        assert committed == live
    assert all("private_key" not in json.dumps(r) for r in committed)
