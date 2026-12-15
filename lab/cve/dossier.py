"""H04 — CVE dossier assembly with an honesty status guard.

The status is DERIVED, never asserted by the caller: class-level synthetic evidence can
never reach `reproduced`; a failed attempt is always `blocked`; no evidence is
`literature_only`; only a successful real build earns `reproduced`.
"""

from lab.cve.catalog import CveMeta

STATUS = ("reproduced", "partially_reproduced", "literature_only", "blocked")
_EVIDENCE_KINDS = ("real_build", "class_synthetic", "none")
_TRACKS = ("D", "E", "F", "G")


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
        "provenance": {"sources": list(meta.sources)},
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
