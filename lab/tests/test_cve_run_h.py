"""H04 orchestrator: assemble the seven dossiers from attempt results (injected — no network)."""

import json
from pathlib import Path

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

    ev = _evidence_for("CVE-2024-31497", {"tier": "class_synthetic", "ok": True, "observed": {"recovered": True}})
    assert ev["kind"] == "class_synthetic" and "relative_path" not in ev
    ev = _evidence_for("CVE-2015-7940", {"tier": "real_build", "ok": True, "evidence_path": "evidence/cve/x.json"})
    assert ev["relative_path"] == "evidence/cve/x.json"
