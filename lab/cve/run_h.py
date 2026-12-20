"""H04 — orchestrate the seven CVE dossiers (D7) and the corpus registry.

`build_dossiers(attempts)` is pure: it maps each catalog CVE's attempt result to an evidence
record and lets the dossier status guard derive the honest status. `run(live=...)` either runs
the real reproductions (slow; Docker/npm/uv) or reads the committed dossiers, then writes
`<out>/D7/<cve>.json`, `<out>/D7/summary.json` and `<out>/registry.json` — the registry describing
the tree `out` names, never the repository's own. A third mode folds in attempts
captured in their own toolchain containers (`attempts=` / `--attempts-from`); `summary.json`
records which of the three the run used in `generated_from`.
"""

import json
import re
from pathlib import Path

from lab.cve.catalog import CATALOG
from lab.cve.dossier import SPEC_FIELD_MAPPING, STATUS, make_dossier, validate_dossier
from lab.corpus.registry import write_registry

_TIER_TO_EVIDENCE = {"real_build": "real_build", "class_synthetic": "class_synthetic", "literature_only": "none"}

#: The one catalog CVE with no reproduction at all: documented from public advisories, never built here.
#: Module level so the live path and a regeneration of the committed dossier cannot spell it two ways.
_LITERATURE_ONLY: dict[str, dict] = {
    "CVE-2019-9155": {"tier": "literature_only",
                      "reason": "documented from the Revised spec table and public advisories; NVD names no "
                                "fixed version (affected <=4.2.0) while OSV GHSA-77jf-fjjf-xcww records the "
                                "fix as 4.3.0, so `fixed` is OSV's value and the two npm releases in between "
                                "(4.2.1, 4.2.2) stay in the gap (provenance.note); no OpenPGP.js build or "
                                "oracle was run in this lab"},
}


_NOTE_SKIP = {"tier", "ok", "partial", "error", "component", "version", "raw_logs", "evidence_path"}


def _evidence_for(attempt: dict) -> dict:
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
    # A silent cut would leave a committed dossier ending mid-word; say that it was cut instead.
    if len(notes) > 400:
        notes = notes[:399].rstrip() + "…"
    ev = {"kind": kind, "notes": notes}
    # Only a real artifact is pointed at. A dossier with no artifact (a class-level synthetic attempt
    # runs in-process, so there is no external tool stdout to keep) carries NO `relative_path`: pointing
    # at itself would claim evidence that does not exist.
    if kind != "none" and attempt.get("evidence_path"):
        ev["relative_path"] = attempt["evidence_path"]
    return ev


def build_dossiers(attempts: dict[str, dict]) -> list[dict]:
    """Assemble one validated dossier per catalog CVE from its attempt result."""
    out = []
    for meta in CATALOG:
        attempt = attempts.get(meta.cve)
        if attempt is None:
            # Một CVE vắng trong `attempts` không được thành dossier `literature_only` với notes rỗng ("{}"):
            # bản ghi đó nói rõ chưa có reproduction nào chạy cho CVE ấy trong lab này.
            attempt = {"tier": "literature_only",
                       "reason": "no attempt was captured for this CVE: no reproduction ran in this lab"}
        dossier = make_dossier(meta, attempt=attempt, evidence=_evidence_for(attempt))
        validate_dossier(dossier)
        out.append(dossier)
    return out


def summarize_status(dossiers: list[dict]) -> dict:
    counts = {s: 0 for s in STATUS}
    for d in dossiers:
        counts[d["status"]] += 1
    return counts


def _repo_relative(p: str, root: Path) -> str:
    """Repo-relative spelling of a captured path, whatever host or container it was captured on.

    Each reproduction runs in its own toolchain container (a JDK for Bouncy Castle, `golang` for
    go-jose, npm for node-forge), so a captured path may be spelled `/w/...` or with the absolute
    path of whatever checkout ran it. Only a path that is a REAL FILE in this repo is rewritten;
    anything else is returned unchanged so the committed-dossier guard can fail loudly on it.
    """
    p = str(p)
    for prefix in (str(root), "/w"):
        if p.startswith(prefix + "/"):
            return p[len(prefix) + 1:]
    if p.startswith("/"):
        parts = p.split("/")
        for i in range(1, len(parts) - 1):  # longest suffix first; at least two components
            cand = "/".join(parts[i:])
            if (root / cand).is_file():
                return cand
    return p


#: Một token phiên bản trong tên tệp log (`bcprov-1.50.stdout.json` -> `1.50`).
_VERSION_TOKEN = re.compile(r"\d+(?:\.\d+)*")


def _vulnerable_log(logs: list[str], version: str | None) -> str:
    """The raw log of the VULNERABLE build among `logs`.

    Every reproduction names its raw log after the version it ran (`bcprov-1.50.stdout.json`) and records
    the version it measured as vulnerable. Taking the first log in sorted order was an accident of the
    pinned version numbers: a bump that sorts the other way would attach the FIXED build's stdout as the
    vulnerable evidence. Select by name, and refuse to guess when that is ambiguous.

    The match is a WHOLE version token, not a substring: `1.5` is not the build `1.51` (`needle in name`
    said it was), so a version that is a prefix of another one no longer hits both logs.
    """
    if not logs:
        raise ValueError("no raw log to choose the vulnerable build from")
    if len(logs) == 1 and not version:
        return logs[0]  # one build was run and the attempt does not name it: nothing to confuse it with
    needle = (version or "").removeprefix("v")  # go-jose writes `v1.0.3`; only the leading `v` is a prefix
    hits = [p for p in logs if needle and needle in _VERSION_TOKEN.findall(Path(p).name)]
    if len(hits) != 1:
        raise ValueError(f"cannot tell which raw log is the vulnerable build {version!r} among {logs}")
    return hits[0]


def _with_logs(attempt: dict, root: Path) -> dict:
    """Make `raw_logs` repo-relative and point `evidence.relative_path` at the vulnerable-side log.

    Without this the dossier pointed at ITSELF (`data/public-corpus/D7/<cve>.json`), so a reader had
    no committed artifact proving the tool was ever run. The raw stdout of the tool now is that artifact.
    """
    logs = [_repo_relative(p, root) for p in (attempt.get("raw_logs") or [])]
    if not logs:
        return attempt
    attempt["raw_logs"] = logs
    attempt["evidence_path"] = _vulnerable_log(logs, attempt.get("version"))
    return attempt


def _live_attempts(root: Path) -> dict[str, dict]:
    from lab.cve.reproductions import (
        bouncy_castle, go_jose, node_forge, openssl_timing, pyca_cryptography, putty_p521,
    )
    rt = root / "runtime" / "cve"
    ev = root / "evidence" / "cve"

    def raw(cve: str) -> Path:
        return ev / cve

    return {
        "CVE-2026-33895": _with_logs(node_forge.attempt(rt / "node_forge", raw_log_dir=raw("CVE-2026-33895")), root),
        "CVE-2016-9121": _with_logs(go_jose.attempt(rt / "go_jose", raw_log_dir=raw("CVE-2016-9121")), root),
        "CVE-2015-7940": _with_logs(bouncy_castle.attempt(rt / "bouncy_castle", raw_log_dir=raw("CVE-2015-7940")), root),
        "CVE-2026-26007": _with_logs(pyca_cryptography.attempt(rt / "pyca", raw_log_dir=raw("CVE-2026-26007")), root),
        "CVE-2024-31497": putty_p521.attempt(),
        "CVE-2024-13176": openssl_timing.attempt(),
        **_LITERATURE_ONLY,
    }


def run(live: bool, out: Path, root: Path | None = None, attempts: dict[str, dict] | None = None) -> dict:
    """Write the seven dossiers, summary.json and the registry.

    `attempts` overrides both modes: it is how a reproduction captured elsewhere (each toolchain lives
    in its own container — Bouncy Castle needs a JDK, go-jose needs `docker run golang`) is folded back
    in without pretending the whole chain ran in one process. The CLI (`--attempts-from`) refuses a
    captured file that omits a catalog CVE, so an incomplete capture stops the run instead of writing a
    `literature_only` dossier nobody measured; a library caller that omits one gets the reason spelled out.

    `out` names where the result is WRITTEN and never where the input is read from: the default mode
    rebuilds from the dossiers committed in this repository, and refuses to run at all when one of them
    is missing rather than synthesising seven `literature_only` dossiers from an empty directory.
    `summary.json` records which of the three sources the run really used (`captured` / `live` /
    `committed`), so the value can be read as evidence instead of as a constant.

    The registry is written BESIDE the dossiers (`out/registry.json`) and describes `out` itself: it used to
    be rebuilt from `root/data/public-corpus` and written there, so a run pointed elsewhere left a registry
    that described the repository's corpus and not the dossiers the run had just written.
    """
    root = root or Path(__file__).resolve().parents[2]
    out = Path(out)
    d7 = out / "D7"
    d7.mkdir(parents=True, exist_ok=True)
    if attempts is not None:
        source = "captured"
        # The one CVE with no reproduction is documented in THIS module, so a captured file carrying an
        # older wording of it can never rewrite the committed reason: the module constant wins.
        attempts = {**{cve: _with_logs(dict(a), root) for cve, a in attempts.items()}, **_LITERATURE_ONLY}
    elif live:
        source = "live"
        attempts = _live_attempts(root)
    else:
        source = "committed"
        committed = root / "data" / "public-corpus" / "D7"
        attempts = {}
        for meta in CATALOG:
            p = committed / f"{meta.cve}.json"
            if not p.is_file():
                raise SystemExit(f"committed dossier missing: {p} — refusing to synthesise literature_only")
            dossier = json.loads(p.read_text())
            if "attempt" not in dossier:
                raise SystemExit(f"committed dossier carries no `attempt`: {p} — refusing to synthesise "
                                 "literature_only")
            attempts[meta.cve] = dossier["attempt"]
    dossiers = build_dossiers(attempts)
    for d in dossiers:
        (d7 / f"{d['cve']}.json").write_text(json.dumps(d, indent=2, ensure_ascii=False) + "\n")
    summary = {"generated_from": source,
               "counts": summarize_status(dossiers), "cves": [d["cve"] for d in dossiers],
               # The dossiers use the repo's key names; this says which key carries each minimum field
               # of the Revised spec §12 (row D7), exactly as D6 metadata does for its own columns.
               "spec_field_mapping": dict(SPEC_FIELD_MAPPING)}
    (out / "D7" / "summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n")
    # The registry describes the tree this run just wrote (`out`), and is written into it: a `--out` that is
    # not the repository's corpus never rewrites `data/public-corpus/registry.json`, and the registry beside
    # the dossiers hashes exactly the files that sit next to it.
    write_registry(root, out=out / "registry.json", corpus_root=out)
    return summary


if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser()
    ap.add_argument("--live", action="store_true")
    ap.add_argument("--attempts-from", type=Path, default=None,
                    help="JSON {cve: attempt} captured by running each reproduction in its own toolchain container")
    ap.add_argument("--root", type=Path, default=None,
                    help="checkout whose committed dossiers are read (default: the one this module lives in)")
    ap.add_argument("--out", default=None,
                    help="tree to write; default <root>/data/public-corpus, so a run started from a "
                         "sub-directory writes beside the dossiers it read instead of under the CWD")
    args = ap.parse_args()
    root = args.root or Path(__file__).resolve().parents[2]
    captured = json.loads(args.attempts_from.read_text()) if args.attempts_from else None
    if captured is not None:
        if not isinstance(captured, dict):
            ap.error(f"--attempts-from must hold a JSON object {{cve: attempt}}, not {type(captured).__name__}")
        # Nhánh committed dừng khi thiếu một dossier; một file captured thiếu CVE thì cũng phải dừng, vì
        # `build_dossiers` sẽ thay mỗi CVE vắng mặt bằng một dossier `literature_only` không ai đo.
        missing = [m.cve for m in CATALOG if m.cve not in captured and m.cve not in _LITERATURE_ONLY]
        if missing:
            ap.error("--attempts-from is missing " + ", ".join(missing)
                     + " — refusing to synthesise literature_only for them")
    out = Path(args.out) if args.out else root / "data" / "public-corpus"
    print(json.dumps(run(args.live, out, root=root, attempts=captured), indent=2, ensure_ascii=False))
