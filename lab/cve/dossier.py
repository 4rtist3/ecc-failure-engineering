"""H04 — CVE dossier assembly with an honesty status guard.

The status is DERIVED, never asserted by the caller: class-level synthetic evidence can
never reach `reproduced`; a failed attempt is always `blocked`; no evidence is
`literature_only`; only a successful real build earns `reproduced`.
"""

from lab.cve.catalog import CveMeta

STATUS = ("reproduced", "partially_reproduced", "literature_only", "blocked")
_EVIDENCE_KINDS = ("real_build", "class_synthetic", "none")
_TRACKS = ("D", "E", "F", "G")

#: The Revised spec (§12, row "D7 - CVE evidence corpus") names nine minimum fields. The dossier keeps
#: the repo's own key names — they are what `catalog.py`, `packages/schemas/cve/cve-dossier.schema.json`
#: and the report already speak — so this map is the ONE place that says which dossier key carries each
#: spec field. A trailing `[]` means "a non-empty array". `validate_dossier` refuses a dossier that
#: stops carrying one of them, so the corpus cannot silently drift below the spec's minimum.
#:
#: The same row also asks the corpus to distinguish CNA/NVD claims from student inference. That is a
#: property of a value, not a tenth field, so it sits beside the sources: `provenance.inference` maps a
#: dossier field to why its value is the student's own reading (see `CveMeta.inference`).
SPEC_FIELD_MAPPING = {
    "CVE": "cve",
    "product": "component",
    "affected_version": "affected",
    "fixed_version": "fixed",
    "precondition": "precondition",
    "root_cause": "root_cause",
    "impact": "impact",
    "CWE": "cwe",
    "source": "provenance.sources[]",
}


def _carries(dossier: dict, path: str) -> bool:
    cur: object = dossier
    for part in path.split("."):
        key, wants_list = (part[:-2], True) if part.endswith("[]") else (part, False)
        if not isinstance(cur, dict) or key not in cur:
            return False
        cur = cur[key]
        if wants_list and not (isinstance(cur, list) and cur):
            return False
    return bool(cur)


def missing_spec_fields(dossier: dict) -> list[str]:
    """Spec §12 D7 minimum fields this dossier does not carry (empty list = conformant)."""
    return [spec for spec, path in SPEC_FIELD_MAPPING.items() if not _carries(dossier, path)]


def _derive_status(attempt: dict, evidence: dict) -> str:
    # 1. A broken/absent attempt is blocked, whatever else is claimed.
    if attempt.get("error"):
        return "blocked"
    kind = evidence.get("kind", "none")
    ok = bool(attempt.get("ok"))
    # 1b. A real build that confirms the flawed code path but not full exploitation
    #     (attempt.partial) caps at partially_reproduced — never the full "reproduced".
    if ok and attempt.get("partial"):
        return "partially_reproduced"
    # 2. Class-level synthetic evidence caps at partially_reproduced.
    if kind == "class_synthetic":
        return "partially_reproduced" if ok else "blocked"
    # 3. A real build that observed the vulnerable behavior is reproduced.
    if kind == "real_build":
        return "reproduced" if ok else "blocked"
    # 4. No evidence -> literature only (documented, not measured here).
    return "literature_only"


def make_dossier(meta: CveMeta, attempt: dict, evidence: dict) -> dict:
    if evidence.get("kind") not in _EVIDENCE_KINDS:
        raise ValueError(f"bad evidence kind: {evidence.get('kind')!r}")
    status = _derive_status(attempt, evidence)
    provenance = {"sources": list(meta.sources)}
    if meta.note:
        provenance["note"] = meta.note
    if meta.inference:
        provenance["inference"] = dict(meta.inference)
    return {
        "cve": meta.cve,
        "component": meta.component,
        "language": meta.language,
        "affected": meta.affected,
        "fixed": meta.fixed,
        "vuln_class": meta.vuln_class,
        "cwe": meta.cwe,
        "precondition": meta.precondition,
        "root_cause": meta.root_cause,
        "impact": meta.impact,
        "track": meta.track,
        "status": status,
        "provenance": provenance,
        "attempt": dict(attempt),
        "evidence": dict(evidence),
    }


def validate_dossier(d: dict) -> None:
    if d.get("status") not in STATUS:
        raise ValueError(f"bad status: {d.get('status')!r}")
    if d.get("track") not in _TRACKS:
        raise ValueError(f"bad track: {d.get('track')!r}")
    if d.get("evidence", {}).get("kind") not in _EVIDENCE_KINDS:
        raise ValueError(f"bad evidence kind: {d.get('evidence', {}).get('kind')!r}")
    if not d.get("provenance", {}).get("sources"):
        raise ValueError("dossier missing provenance.sources")
    missing = missing_spec_fields(d)
    if missing:
        raise ValueError(f"dossier misses the spec §12 D7 minimum fields: {missing}")
    # The four checks above give readable messages; the shared JSON schema is what the backend and the
    # evidence tooling also validate against, so a dossier that only passes the local checks (an
    # absolute `evidence.relative_path`, a malformed CWE, an unknown top-level key) must not be written.
    from lab.common.schemas import validate

    errors = validate("cve-dossier", d)
    if errors:
        raise ValueError("dossier violates packages/schemas/cve/cve-dossier.schema.json: " + "; ".join(errors))
    # The module docstring promises the status is DERIVED, never asserted by the caller: `make_dossier` derives it
    # on the WRITE path, and this is the same derivation on the CHECK path. Without it a hand-edited dossier could
    # claim "reproduced" on class-level or absent evidence and still validate.
    attempt = d.get("attempt")
    if isinstance(attempt, dict):
        derived = _derive_status(attempt, d["evidence"])
        if d.get("status") != derived:
            raise ValueError(
                f"status {d.get('status')!r} is not the status derived from attempt/evidence ({derived!r})"
            )
