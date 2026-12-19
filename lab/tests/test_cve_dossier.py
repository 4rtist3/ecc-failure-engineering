import pytest

from lab.cve.catalog import CATALOG, CveMeta
from lab.cve.dossier import SPEC_FIELD_MAPPING, STATUS, make_dossier, missing_spec_fields, validate_dossier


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


def test_committed_dossiers_point_at_real_evidence():
    """A `real_build` dossier must point at a committed raw log, never at itself.

    Before this guard every dossier's `evidence.relative_path` was `data/public-corpus/D7/<cve>.json` —
    the dossier pointing at itself, which proves nothing about whether the tool was ever run.
    `class_synthetic` / `none` dossiers are exempt: there is no external tool whose stdout could be kept
    (PuTTY's signatures are generated in-process), and the attempt itself is the record.
    """
    import json
    from pathlib import Path

    root = Path(__file__).resolve().parents[2]
    d7 = root / "data" / "public-corpus" / "D7"
    seen_real_build = 0
    for path in sorted(d7.glob("CVE-*.json")):
        d = json.loads(path.read_text())
        rel = d["evidence"].get("relative_path")
        if d["evidence"]["kind"] != "real_build":
            continue
        seen_real_build += 1
        assert rel, f"{path.name}: real_build dossier without evidence.relative_path"
        assert not rel.startswith("data/public-corpus/D7/"), f"{path.name}: evidence points at the dossier itself"
        assert (root / rel).is_file(), f"{path.name}: evidence.relative_path does not exist: {rel}"
        for log in d["attempt"].get("raw_logs", []):
            assert (root / log).is_file(), f"{path.name}: raw log missing: {log}"
    assert seen_real_build >= 2, "expected at least the two reproduced dossiers to be real_build"


def test_validate_rejects_absolute_evidence_path():
    """The shared schema forbids a leading `/`: a dossier may not point at a path that only exists on
    the machine that ran the reproduction."""
    d = make_dossier(_meta(), attempt={"tier": "real_build", "ok": True},
                     evidence={"kind": "real_build", "notes": "x", "relative_path": "/home/me/log.json"})
    with pytest.raises(ValueError):
        validate_dossier(d)


def test_committed_dossiers_validate_against_the_shared_schema():
    """Every committed dossier is valid against packages/schemas/cve/cve-dossier.schema.json — the same
    schema the backend and the evidence tooling validate against."""
    import json
    from pathlib import Path

    from lab.common.schemas import validate

    root = Path(__file__).resolve().parents[2]
    paths = sorted((root / "data" / "public-corpus" / "D7").glob("CVE-*.json"))
    assert len(paths) == 7
    for path in paths:
        assert validate("cve-dossier", json.loads(path.read_text())) == [], path.name


def test_catalog_cwe_and_versions_match_the_primary_source():
    """The two entries whose CWE/versions were re-read from the NVD API on 18/12/2026.

    NVD is the primary source for `cwe`; where the report's failure-class taxonomy uses another CWE for
    the same class, `note` says so instead of leaving the two to be read as a contradiction.
    """
    by = {m.cve: m for m in CATALOG}
    putty, ossl = by["CVE-2024-31497"], by["CVE-2024-13176"]
    assert (putty.cwe, ossl.cwe) == ("CWE-338", "CWE-385")
    assert putty.note and ossl.note
    assert putty.affected == "0.68-0.80" and putty.fixed == "0.81"
    for branch in ("1.0.2-<1.0.2zl", "1.1.1-<1.1.1zb", "3.0.0-<3.0.16", "3.1.0-<3.1.8",
                   "3.2.0-<3.2.4", "3.3.0-<3.3.3", "3.4.0-<3.4.1"):
        assert branch in ossl.affected, branch
    for fix in ("1.0.2zl", "1.1.1zb", "3.0.16", "3.1.8", "3.2.4", "3.3.3", "3.4.1"):
        assert fix in ossl.fixed, fix
    assert any("secadv/20250120" in s for s in ossl.sources)  # the vendor advisory, not only the list post
    attempt = {"tier": "literature_only"}
    evidence = {"kind": "none", "notes": "x"}
    assert make_dossier(ossl, attempt=attempt, evidence=evidence)["provenance"]["note"] == ossl.note
    assert "note" not in make_dossier(by["CVE-2019-9155"], attempt=attempt, evidence=evidence)["provenance"]


def test_inferred_values_are_declared_instead_of_read_as_sourced():
    """Revised spec §12 D7: the corpus must distinguish CNA/NVD claims from student inference.

    CVE-2019-9155 is where it matters — NVD names no fixed version and OSV names 4.3.0 — so `fixed` is
    the student's own reading and has to say so, next to the sources, instead of being read as a claim
    of either advisory.
    """
    import json
    from pathlib import Path

    root = Path(__file__).resolve().parents[2]
    meta = next(m for m in CATALOG if m.cve == "CVE-2019-9155")
    assert [field for field, _ in meta.inference] == ["fixed"]
    assert any("GHSA-77jf-fjjf-xcww" in s for s in meta.sources), "the OSV advisory the value is compared with"
    d = make_dossier(meta, attempt={"tier": "literature_only"}, evidence={"kind": "none", "notes": "x"})
    assert d["provenance"]["inference"] == {"fixed": dict(meta.inference)["fixed"]}
    validate_dossier(d)
    # … and the committed dossier carries exactly that, so the corpus and the catalog cannot disagree
    committed = json.loads((root / "data" / "public-corpus" / "D7" / "CVE-2019-9155.json").read_text())
    assert committed["provenance"]["inference"] == d["provenance"]["inference"]
    assert committed["provenance"]["sources"] == list(meta.sources)
    assert committed["fixed"] == meta.fixed == "4.2.1"  # the value stays; only its basis is declared
    # an inference about a field the dossier does not carry is refused by the shared schema
    d["provenance"]["inference"] = {"cwe": "not a source claim"}
    with pytest.raises(ValueError):
        validate_dossier(d)


def test_every_dossier_carries_the_spec_d7_minimum_fields():
    """Revised spec §12 lists nine minimum fields for D7; the dossier names four of them differently,
    so the mapping must stay complete and every dossier must still carry all nine."""
    assert set(SPEC_FIELD_MAPPING) == {"CVE", "product", "affected_version", "fixed_version", "precondition",
                                       "root_cause", "impact", "CWE", "source"}
    for m in CATALOG:
        d = make_dossier(m, attempt={"tier": "literature_only"}, evidence={"kind": "none", "notes": "x"})
        assert missing_spec_fields(d) == [], m.cve
        validate_dossier(d)


def test_a_dossier_missing_a_spec_field_is_refused():
    d = make_dossier(_meta(), attempt={"tier": "real_build", "ok": True},
                     evidence={"kind": "real_build", "notes": "x"})
    d["provenance"]["sources"] = []
    assert missing_spec_fields(d) == ["source"]
    with pytest.raises(ValueError, match="provenance.sources"):  # the older, more specific check wins
        validate_dossier(d)
    d["provenance"]["sources"] = ["https://example.invalid/advisory"]
    d.pop("fixed")
    assert missing_spec_fields(d) == ["fixed_version"]
    with pytest.raises(ValueError, match="minimum fields"):
        validate_dossier(d)
