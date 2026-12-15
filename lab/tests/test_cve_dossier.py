import pytest

from lab.cve.catalog import CATALOG, CveMeta
from lab.cve.dossier import STATUS, make_dossier, validate_dossier


def _meta():
    return CATALOG[0]


def test_catalog_seven_entries_provenance():
    assert len(CATALOG) == 7
    cves = {m.cve for m in CATALOG}
    assert cves == {
        "CVE-2015-7940",
        "CVE-2016-9121",
        "CVE-2024-31497",
        "CVE-2024-13176",
        "CVE-2026-26007",
        "CVE-2026-33895",
        "CVE-2019-9155",
    }
    for m in CATALOG:
        assert isinstance(m, CveMeta)
        assert m.sources and all(s.startswith("http") for s in m.sources)
    gojose = next(m for m in CATALOG if m.cve == "CVE-2016-9121")
    assert gojose.fixed == "1.0.4"  # advisory-correct, NOT proposal's 1.0.5


def test_real_build_success_reproduced():
    d = make_dossier(
        _meta(),
        attempt={"tier": "real_build", "ok": True},
        evidence={"kind": "real_build", "notes": "observed vuln behavior"},
    )
    assert d["status"] == "reproduced"
    validate_dossier(d)


def test_class_synthetic_cannot_be_reproduced():
    d = make_dossier(
        _meta(),
        attempt={"tier": "class_synthetic", "ok": True},
        evidence={"kind": "class_synthetic", "notes": "class recovered on toy target"},
    )
    assert d["status"] == "partially_reproduced"


def test_attempt_error_is_blocked():
    d = make_dossier(
        _meta(),
        attempt={"tier": "real_build", "error": "docker not available", "reason": "docker not available"},
        evidence={"kind": "none", "notes": "could not build"},
    )
    assert d["status"] == "blocked"
    assert d["attempt"].get("reason")


def test_evidence_none_literature_only():
    d = make_dossier(
        _meta(),
        attempt={"tier": "literature_only"},
        evidence={"kind": "none", "notes": "host unsuitable, documented"},
    )
    assert d["status"] == "literature_only"


def test_status_enum_exact():
    assert STATUS == ("reproduced", "partially_reproduced", "literature_only", "blocked")


def test_validate_rejects_bad_status():
    d = make_dossier(_meta(), attempt={"tier": "real_build", "ok": True}, evidence={"kind": "real_build", "notes": "x"})
    d["status"] = "works"
    with pytest.raises(ValueError):
        validate_dossier(d)


def test_real_build_partial_flag_is_partially_reproduced():
    # A real build that confirms the flawed code path but not full exploitation
    # (e.g. go-jose: missing curve check confirmed, but modern Go stdlib backstops the
    # silent key leak) must map to partially_reproduced, never reproduced.
    d = make_dossier(
        _meta(),
        attempt={"tier": "real_build", "ok": True, "partial": True},
        evidence={"kind": "real_build", "notes": "missing check confirmed; stdlib backstop prevents silent exploit"},
    )
    assert d["status"] == "partially_reproduced"
