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
    forge = make_dossier(by["CVE-2026-33895"], attempt=attempt, evidence=evidence)
    assert forge["provenance"]["note"] == by["CVE-2026-33895"].note
    # the key is optional: an entry that carries no note must not gain an empty one
    from dataclasses import replace
    assert "note" not in make_dossier(replace(by["CVE-2026-33895"], note=""), attempt=attempt,
                                      evidence=evidence)["provenance"]


#: The word a note uses for each NVD weakness source; a source with no friendly name must be quoted by its id.
_SOURCE_TOKENS = {
    "nvd@nist.gov": "NVD",
    "security-advisories@github.com": "GitHub",
    "openssl-security@openssl.org": "OpenSSL CNA",
}


def test_every_note_names_what_the_nvd_record_lists():
    """`catalog.py` promises that `note` says what the NVD record lists and which source attributed it.

    The values, the weakness type and the attributing source are read from the seven committed NVD API 2.0
    responses, so the promise is checked against the source instead of a hand-written list — the tenth review
    wave found four entries that used the taxonomy's CWE-20 with no note at all, and the eleventh found the
    first version of this check skipped exactly the two entries whose `cwe` NVD itself assigns.
    """
    import json
    from pathlib import Path

    root = Path(__file__).resolve().parents[2]
    nvd = root / "docs" / "report" / "verification" / "nvd-2026-12-19"
    assert nvd.is_dir(), "the seven raw NVD responses are committed evidence for this check"
    assert sorted(p.name for p in nvd.glob("*.json")) == sorted(f"{m.cve}.json" for m in CATALOG)
    for m in CATALOG:
        cve = json.loads((nvd / f"{m.cve}.json").read_text())["vulnerabilities"][0]["cve"]
        weaknesses = cve.get("weaknesses", [])
        assert weaknesses, f"{m.cve}: the NVD record lists no weakness"
        assert m.note.strip(), f"{m.cve}: no note"
        for w in weaknesses:
            for d in w.get("description", []):
                assert d["value"] in m.note, f"{m.cve}: the note does not name {d['value']}"
            assert w["type"] in m.note, f"{m.cve}: the note does not name the {w['type']} weakness type"
            token = _SOURCE_TOKENS.get(w["source"], w["source"])
            assert token in m.note, f"{m.cve}: the note does not name the source {w['source']} ({token})"


def test_committed_dossiers_match_the_catalog():
    """A later edit to `catalog.py` that forgets to regenerate D7 has to go red.

    The registry is pinned against the corpus files and the files against the schema, but nothing pinned them
    against the catalog they are generated from (11-A MINOR-3).
    """
    import json
    from pathlib import Path

    root = Path(__file__).resolve().parents[2]
    for m in CATALOG:
        d = json.loads((root / "data" / "public-corpus" / "D7" / f"{m.cve}.json").read_text())
        assert (d["cwe"], d["affected"], d["fixed"]) == (m.cwe, m.affected, m.fixed), m.cve
        assert d["provenance"]["note"] == m.note, m.cve
        assert d["provenance"]["sources"] == list(m.sources), m.cve


def test_the_quoted_values_are_in_the_committed_evidence():
    """The values the last two waves changed rest on raw responses committed next to the seven NVD ones.

    Nothing read them, so a directory that never made it into the repo would have left the dossiers quoting
    evidence that is not there (11-A MAJOR-2, 11-B M3): the fixed version of CVE-2019-9155 comes from the OSV
    record, the two npm releases the note names sit between the affected and the fixed one, and the lower
    bound of CVE-2026-33895 comes from CERT/CC VU#725167 while its fix and its CWE come from the repository
    advisory the NVD record does not carry.
    """
    import json
    import re
    from pathlib import Path

    root = Path(__file__).resolve().parents[2]
    ver = root / "docs" / "report" / "verification"
    by = {m.cve: m for m in CATALOG}

    osv = json.loads((ver / "osv-2026-12-19" / "GHSA-77jf-fjjf-xcww.json").read_text())
    events = osv["affected"][0]["ranges"][0]["events"]
    assert osv["aliases"] == ["CVE-2019-9155"]
    assert events == [{"introduced": "0"}, {"fixed": "4.3.0"}]
    assert by["CVE-2019-9155"].fixed == events[1]["fixed"]

    pack = json.loads((ver / "npm-2026-12-19" / "openpgp-packument.json").read_text())
    versions = [v for v in pack["versions"] if re.fullmatch(r"4\.\d+\.\d+", v)]
    assert sorted(v for v in versions if "4.2.0" < v < "4.3.0") == ["4.2.1", "4.2.2"]

    ghsa = json.loads((ver / "ghsa-2026-12-19" / "GHSA-q67f-28xg-22rw.json").read_text())
    vuln = ghsa["vulnerabilities"][0]
    assert ghsa["cve_id"] == "CVE-2026-33895" and vuln["package"]["name"] == "node-forge"
    assert (vuln["vulnerable_version_range"], vuln["first_patched_version"]) == ("< 1.4.0", "1.4.0")
    assert [c["cwe_id"] for c in ghsa["cwes"]] == ["CWE-347"]
    forge = by["CVE-2026-33895"]
    assert (forge.fixed, forge.cwe) == (vuln["first_patched_version"], ghsa["cwes"][0]["cwe_id"])
    assert "0.7.4" in forge.note and "725167" in forge.note and "GHSA-q67f-28xg-22rw" in forge.note

    cert = (ver / "cert-2026-12-19" / "VU-725167.html").read_text(encoding="utf-8")
    assert "0.7.4" in cert and "node-forge" in cert


def test_inferred_values_are_declared_instead_of_read_as_sourced():
    """Revised spec §12 D7: the corpus must distinguish CNA/NVD claims from student inference.

    No committed dossier declares an inference today: the one field that used to be the student's own
    reading — CVE-2019-9155's `fixed` — now carries the value its own cited advisory states (OSV records
    `fixed 4.3.0`; NVD names none). The mechanism still has to work, and no dossier may declare an inference
    the catalog does not.
    """
    import json
    from dataclasses import replace
    from pathlib import Path

    root = Path(__file__).resolve().parents[2]
    meta = next(m for m in CATALOG if m.cve == "CVE-2019-9155")
    assert meta.inference == ()
    assert meta.fixed == "4.3.0"  # what the cited OSV advisory records; NVD names no fixed version
    assert any("GHSA-77jf-fjjf-xcww" in s for s in meta.sources), "the advisory the value comes from"
    attempt = {"tier": "literature_only"}
    evidence = {"kind": "none", "notes": "x"}
    committed = json.loads((root / "data" / "public-corpus" / "D7" / "CVE-2019-9155.json").read_text())
    assert committed["fixed"] == meta.fixed
    assert committed["provenance"]["sources"] == list(meta.sources)
    assert "inference" not in committed["provenance"]
    # the mechanism itself: a declared inference is carried into the dossier …
    d = make_dossier(replace(meta, inference=(("fixed", "why"),)), attempt=attempt, evidence=evidence)
    assert d["provenance"]["inference"] == {"fixed": "why"}
    validate_dossier(d)
    # … and an inference about a field the shared schema does not allow is refused
    d["provenance"]["inference"] = {"cwe": "not a source claim"}
    with pytest.raises(ValueError):
        validate_dossier(d)
    # the corpus and the catalog cannot disagree: every committed dossier declares exactly what the catalog does
    for m in CATALOG:
        path = root / "data" / "public-corpus" / "D7" / f"{m.cve}.json"
        assert json.loads(path.read_text())["provenance"].get("inference", {}) == dict(m.inference), m.cve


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
