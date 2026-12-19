"""H04 orchestrator: assemble the seven dossiers from attempt results (injected — no network)."""

import json
from pathlib import Path

import pytest

from lab.cve.run_h import build_dossiers, summarize_status

ROOT = Path(__file__).resolve().parents[2]

CVES = {
    "CVE-2015-7940", "CVE-2016-9121", "CVE-2024-31497",
    "CVE-2024-13176", "CVE-2026-26007", "CVE-2026-33895", "CVE-2019-9155",
}


def _fake_attempts():
    """One attempt per committed tier: real build (ok / partial / failed) and class-level synthetic.
    CVE-2019-9155 has no attempt at all — that is what `literature_only` means."""
    return {
        "CVE-2015-7940": {"tier": "real_build", "ok": True, "observed": {"invalid_accepted": True}},
        "CVE-2016-9121": {"tier": "real_build", "ok": True, "partial": True, "observed": {"outcome": "stdlib_backstop"}},
        "CVE-2024-31497": {"tier": "class_synthetic", "ok": True, "observed": {"recovered": True}},
        "CVE-2024-13176": {"tier": "real_build", "ok": False, "reason": "host unsuitable"},
        "CVE-2026-26007": {"tier": "class_synthetic", "ok": True, "observed": {"small_order": 3}},
        "CVE-2026-33895": {"tier": "real_build", "ok": True, "observed": {"s_plus_l_accepts": True}},
    }


def test_build_dossiers_seven_valid():
    ds = build_dossiers(_fake_attempts())
    assert len(ds) == 7
    assert {d["cve"] for d in ds} == CVES
    for d in ds:
        assert d["status"] in ("reproduced", "partially_reproduced", "literature_only", "blocked")


def test_no_fake_reproduced():
    ds = build_dossiers(_fake_attempts())
    by = {d["cve"]: d for d in ds}
    # class_synthetic evidence may never be "reproduced"
    assert by["CVE-2024-31497"]["status"] == "partially_reproduced"
    assert by["CVE-2026-26007"]["status"] == "partially_reproduced"
    # go-jose partial flag -> partially, not reproduced
    assert by["CVE-2016-9121"]["status"] == "partially_reproduced"
    # full real builds -> reproduced
    assert by["CVE-2015-7940"]["status"] == "reproduced"
    assert by["CVE-2026-33895"]["status"] == "reproduced"
    # a real build that could not be measured -> blocked
    assert by["CVE-2024-13176"]["status"] == "blocked"
    # no attempt at all -> literature only
    assert by["CVE-2019-9155"]["status"] == "literature_only"


def test_summary_counts():
    ds = build_dossiers(_fake_attempts())
    summary = summarize_status(ds)
    assert summary["reproduced"] == 2
    assert summary["partially_reproduced"] == 3
    assert summary["literature_only"] == 1
    assert summary["blocked"] == 1
    assert sum(summary.values()) == 7


def test_summary_counts_match_the_committed_distribution():
    """The injected attempts mirror the committed tiers, so the derived counts must equal D7/summary.json."""
    committed = json.loads((ROOT / "data" / "public-corpus" / "D7" / "summary.json").read_text())
    assert summarize_status(build_dossiers(_fake_attempts())) == committed["counts"]


def test_generated_from_names_the_source_the_run_really_used(tmp_path, monkeypatch):
    """`summary.json` must say which of the three sources the run used — it used to say `captured` always.

    The value was derived from `attempts`, which the default mode itself fills in from disk, so the
    `committed` branch was dead and the field could not be read as evidence (12-B MAJOR-1). The default
    mode also read its input from `--out`, so a run pointed at an empty directory quietly wrote seven
    `literature_only` dossiers and still printed `captured` (12-B MAJOR-2). Both are pinned here, on a
    temporary root and with the registry writer stubbed, so the test never writes into the repository.
    """
    from lab.cve import run_h
    from lab.cve.catalog import CATALOG

    written: list[Path] = []
    monkeypatch.setattr(run_h, "write_registry", lambda root: written.append(Path(root)))

    committed = tmp_path / "data" / "public-corpus" / "D7"
    committed.mkdir(parents=True)
    for meta in CATALOG:
        (committed / f"{meta.cve}.json").write_text(json.dumps({"attempt": {"tier": "literature_only"}}))
    out = tmp_path / "out"

    assert run_h.run(False, out, root=tmp_path)["generated_from"] == "committed"
    # an explicit `attempts` wins over `--live`: the run folded in captured results, it did not run them
    assert run_h.run(True, out, root=tmp_path, attempts=_fake_attempts())["generated_from"] == "captured"
    monkeypatch.setattr(run_h, "_live_attempts", lambda root: _fake_attempts())
    assert run_h.run(True, out, root=tmp_path)["generated_from"] == "live"
    assert written == [tmp_path, tmp_path, tmp_path], "the registry is rebuilt from the run's own root"

    # the documented-only CVE comes from the module, so a captured file cannot rewrite its reason
    run_h.run(False, out, root=tmp_path, attempts={"CVE-2019-9155": {"tier": "literature_only",
                                                                    "reason": "stale wording"}})
    dossier = json.loads((out / "D7" / "CVE-2019-9155.json").read_text())
    assert dossier["attempt"]["reason"] == run_h._LITERATURE_ONLY["CVE-2019-9155"]["reason"]
    on_disk = json.loads((ROOT / "data" / "public-corpus" / "D7" / "CVE-2019-9155.json").read_text())
    assert on_disk["attempt"]["reason"] == run_h._LITERATURE_ONLY["CVE-2019-9155"]["reason"], \
        "the committed dossier must carry the module's own wording"

    # a missing committed dossier stops the run instead of synthesising literature_only
    (committed / "CVE-2015-7940.json").unlink()
    with pytest.raises(SystemExit, match="committed dossier missing"):
        run_h.run(False, out, root=tmp_path)


def test_blocked_on_attempt_error():
    att = _fake_attempts()
    att["CVE-2015-7940"] = {"tier": "real_build", "error": "docker down", "reason": "docker down"}
    ds = build_dossiers(att)
    by = {d["cve"]: d for d in ds}
    assert by["CVE-2015-7940"]["status"] == "blocked"


def test_evidence_notes_nonempty_without_observed_key():
    # pyca-shaped attempt: no "observed", carries real_probe/class_demo instead.
    att = _fake_attempts()
    att["CVE-2026-26007"] = {"tier": "class_synthetic", "ok": True,
                             "real_probe": {"curve_supported": True},
                             "class_demo": {"class_ok": True, "small_order": 3}}
    ds = build_dossiers(att)
    by = {d["cve"]: d for d in ds}
    notes = by["CVE-2026-26007"]["evidence"]["notes"]
    assert notes and notes != "{}"


def test_captured_log_paths_are_normalised_to_this_repo(tmp_path):
    """Each reproduction runs in its own toolchain container, so a captured path arrives spelled
    three ways: this checkout, the container mount `/w`, or another checkout's absolute path."""
    from lab.cve.run_h import _repo_relative, _with_logs

    rel = "evidence/cve/CVE-2015-7940/bcprov-1.50.stdout.json"
    (tmp_path / rel).parent.mkdir(parents=True)
    (tmp_path / rel).write_text("{}\n")
    for spelling in (str(tmp_path / rel), "/w/" + rel, "/home/someone/ecc-ra/" + rel):
        assert _repo_relative(spelling, tmp_path) == rel, spelling
    # nothing in this repo matches -> unchanged, so the committed-dossier guard fails loudly on it
    assert _repo_relative("/nowhere/at/all/stdout.json", tmp_path) == "/nowhere/at/all/stdout.json"
    att = _with_logs({"tier": "real_build", "ok": True, "raw_logs": ["/home/someone/ecc-ra/" + rel]}, tmp_path)
    assert att["raw_logs"] == [rel] and att["evidence_path"] == rel


def test_no_artifact_means_no_relative_path():
    """A class-level attempt runs in-process: there is no tool stdout, so the dossier must not point
    at itself (which would claim evidence that does not exist)."""
    from lab.cve.run_h import _evidence_for

    ev = _evidence_for({"tier": "class_synthetic", "ok": True, "observed": {"recovered": True}})
    assert ev["kind"] == "class_synthetic" and "relative_path" not in ev
    ev = _evidence_for({"tier": "real_build", "ok": True, "evidence_path": "evidence/cve/x.json"})
    assert ev["relative_path"] == "evidence/cve/x.json"


def test_vulnerable_log_is_selected_by_version_not_by_sort_order():
    """`logs[0]` was the vulnerable build only because the pinned version numbers happen to sort that way."""
    from lab.cve.run_h import _vulnerable_log

    logs = ["evidence/cve/x/node-forge-1.3.3.stdout.json", "evidence/cve/x/node-forge-1.4.0.stdout.json"]
    assert _vulnerable_log(logs, "1.3.3") == logs[0]
    assert _vulnerable_log(sorted(logs, reverse=True), "1.3.3") == logs[0]  # arrival order must not matter
    assert _vulnerable_log(logs, "1.4.0") == logs[1]  # a version bump that sorts the other way
    # go-jose records its version with a leading `v` and names the file without it
    assert _vulnerable_log(["a/go-jose-1.0.3.stdout.json", "a/go-jose-1.0.4.stdout.json"], "v1.0.3") == \
        "a/go-jose-1.0.3.stdout.json"
    with pytest.raises(ValueError, match="vulnerable build"):
        _vulnerable_log(logs, "9.9.9")  # nothing matches: never guess
    with pytest.raises(ValueError, match="vulnerable build"):
        _vulnerable_log(logs + ["evidence/cve/x/node-forge-1.3.3-retry.stdout.json"], "1.3.3")  # ambiguous


def test_committed_dossiers_point_at_the_vulnerable_build():
    """The committed dossiers were written by the old `logs[0]` rule; the version-based selection must
    reproduce them exactly, so this is a regression guard and not a silent change of evidence."""
    from lab.cve.run_h import _vulnerable_log

    checked = 0
    for p in sorted((ROOT / "data" / "public-corpus" / "D7").glob("CVE-*.json")):
        dossier = json.loads(p.read_text())
        attempt = dossier.get("attempt", {})
        logs, version = attempt.get("raw_logs"), attempt.get("version")
        if not logs:
            continue
        assert _vulnerable_log(logs, version) == attempt["evidence_path"], p.name
        assert dossier["evidence"]["relative_path"] == attempt["evidence_path"], p.name
        checked += 1
    assert checked == 4, "the four real-build dossiers carry raw logs"
