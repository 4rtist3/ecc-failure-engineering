"""H04 — orchestrate the seven CVE dossiers (D7) and the corpus registry.

`build_dossiers(attempts)` is pure: it maps each catalog CVE's attempt result to an evidence
record and lets the dossier status guard derive the honest status. `run(live=...)` either runs
the real reproductions (slow; Docker/npm/uv) or reads the committed dossiers, then writes
data/public-corpus/D7/<cve>.json, summary.json, and the registry.
"""

import json
from pathlib import Path

from lab.cve.catalog import CATALOG
from lab.cve.dossier import STATUS, make_dossier, validate_dossier
from lab.corpus.registry import write_registry

_TIER_TO_EVIDENCE = {"real_build": "real_build", "class_synthetic": "class_synthetic", "literature_only": "none"}


_NOTE_SKIP = {"tier", "ok", "partial", "error", "component", "version"}


def _evidence_for(cve: str, attempt: dict) -> dict:
    kind = "none" if attempt.get("error") else _TIER_TO_EVIDENCE.get(attempt.get("tier"), "none")
    # Prefer an explicit reason, then `observed`, then a compact dump of the attempt's own
    # payload keys (e.g. real_probe/class_demo) so evidence is never an empty "{}".
    observed = attempt.get("observed")
    if attempt.get("reason"):
        notes = attempt["reason"]
    elif observed:
        notes = json.dumps(observed, ensure_ascii=False)
    else:
        payload = {k: v for k, v in attempt.items() if k not in _NOTE_SKIP}
        notes = json.dumps(payload, ensure_ascii=False) if payload else "{}"
    ev = {"kind": kind, "notes": notes[:400]}
    if kind != "none":
        ev["relative_path"] = attempt.get("evidence_path") or f"data/public-corpus/D7/{cve}.json"
    return ev


def build_dossiers(attempts: dict[str, dict]) -> list[dict]:
    """Assemble one validated dossier per catalog CVE from its attempt result."""
    out = []
    for meta in CATALOG:
        attempt = attempts.get(meta.cve, {"tier": "literature_only"})
        dossier = make_dossier(meta, attempt=attempt, evidence=_evidence_for(meta.cve, attempt))
        validate_dossier(dossier)
        out.append(dossier)
    return out


def summarize_status(dossiers: list[dict]) -> dict:
    counts = {s: 0 for s in STATUS}
    for d in dossiers:
        counts[d["status"]] += 1
    return counts


def _live_attempts(root: Path) -> dict[str, dict]:
    from lab.cve.reproductions import (
        bouncy_castle, go_jose, node_forge, openssl_timing, pyca_cryptography, putty_p521,
    )
    rt = root / "runtime" / "cve"
    return {
        "CVE-2026-33895": node_forge.attempt(rt / "node_forge"),
        "CVE-2016-9121": go_jose.attempt(rt / "go_jose"),
        "CVE-2015-7940": bouncy_castle.attempt(rt / "bouncy_castle"),
        "CVE-2026-26007": pyca_cryptography.attempt(rt / "pyca"),
        "CVE-2024-31497": putty_p521.attempt(),
        "CVE-2024-13176": openssl_timing.attempt(),
        "CVE-2019-9155": {"tier": "literature_only",
                          "reason": "documented from the Revised spec table and public advisories (OSV/GitLab/Snyk; OSV ties the fix to 4.3.0); "
                                    "no OpenPGP.js build or oracle was run in this lab"},
    }


def run(live: bool, out: Path, root: Path | None = None) -> dict:
    """Write the seven dossiers, summary.json and the registry. live => run real reproductions."""
    root = root or Path(__file__).resolve().parents[2]
    out = Path(out)
    d7 = out / "D7"
    d7.mkdir(parents=True, exist_ok=True)
    if live:
        attempts = _live_attempts(root)
    else:
        attempts = {}
        for meta in CATALOG:
            p = d7 / f"{meta.cve}.json"
            if p.exists():
                attempts[meta.cve] = json.loads(p.read_text()).get("attempt", {"tier": "literature_only"})
    dossiers = build_dossiers(attempts)
    for d in dossiers:
        (d7 / f"{d['cve']}.json").write_text(json.dumps(d, indent=2, ensure_ascii=False) + "\n")
    summary = {"generated_from": "live" if live else "committed", "counts": summarize_status(dossiers),
               "cves": [d["cve"] for d in dossiers]}
    (out / "D7" / "summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n")
    write_registry(root)
    return summary


if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser()
    ap.add_argument("--live", action="store_true")
    ap.add_argument("--out", default="data/public-corpus")
    args = ap.parse_args()
    print(json.dumps(run(args.live, Path(args.out)), indent=2, ensure_ascii=False))
