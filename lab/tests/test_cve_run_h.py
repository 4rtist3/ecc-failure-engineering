"""H04 orchestrator: assemble six dossiers from attempt results (injected — no network)."""

import json

from lab.cve.run_h import build_dossiers, summarize_status

CVES = {
    "CVE-2015-7940", "CVE-2016-9121", "CVE-2024-31497",
    "CVE-2024-13176", "CVE-2026-26007", "CVE-2026-33895", "CVE-2019-9155",
}


def _fake_attempts():
    return {
        "CVE-2015-7940": {"tier": "real_build", "ok": True, "observed": {"invalid_accepted": True}},
        "CVE-2016-9121": {"tier": "real_build", "ok": True, "partial": True, "observed": {"outcome": "stdlib_backstop"}},
        "CVE-2024-31497": {"tier": "class_synthetic", "ok": True, "observed": {"recovered": True}},
        "CVE-2024-13176": {"tier": "literature_only", "ok": False, "reason": "host unsuitable"},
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
    # literature only
    assert by["CVE-2024-13176"]["status"] == "literature_only"


def test_summary_counts():
    ds = build_dossiers(_fake_attempts())
    summary = summarize_status(ds)
    assert summary["reproduced"] == 2
    assert summary["partially_reproduced"] == 3
    assert summary["literature_only"] == 2
    assert sum(summary.values()) == 7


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
