"""L06 (full) — portfolio reproducibility report, aggregated only from real artifacts.

Reads the committed run index (`evidence/run-index.json`, written by `evidence/extract_evidence.py`
from `runs/**/manifest.json`), the CVE dossiers under data/public-corpus/D7/, and the corpus registry.
It surfaces only whitelisted manifest fields (run_id/track/profile/status/outcome) — never raw
observation payloads — so no private key can leak (same invariant as lab/reporting/report.py). Runs
with status failed/timed_out/cancelled are shown, not hidden.
"""

import json
from collections import defaultdict
from pathlib import Path

from lab.cve.dossier import STATUS

_RUN_FIELDS = ("run_id", "track", "profile", "status", "outcome", "sample_count", "controls", "created_at",
               "source_type", "curve", "build", "attack_succeeded")


#: Committed projection of `runs/**/manifest.json` — the report reads this, never `runs/` itself.
RUN_INDEX = Path("evidence") / "run-index.json"


def scan_runs(runs_root: Path) -> list[dict]:
    """Return one dict per run (whitelisted manifest fields). Dirs without a manifest are skipped."""
    out = []
    if not runs_root.exists():
        return out
    # Direct run dirs (runs/<run_id>/manifest.json) AND aggregate experiment dirs
    # (runs/track-*/<ts>/manifest.json). Both are evidence; the dashboard links to the directory.
    for mf in sorted(runs_root.rglob("manifest.json")):
        d = mf.parent
        try:
            m = json.loads(mf.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        row = {k: m.get(k, "") for k in _RUN_FIELDS}
        # Per-side manifests say it outright. A raw run written by the generic runner does not, but its
        # evaluator outcome does decide the question ("recovered" is only ever written after dG == Q was
        # checked), so derive it there. A cycle verdict / failed run decides nothing → None, never a guess.
        if row["attack_succeeded"] in ("", None):
            row["attack_succeeded"] = _attack_succeeded_from_outcome(m)
        controls = m.get("controls")
        disabled = controls.get("disabled") if isinstance(controls, dict) else None
        row["disabled_control"] = ", ".join(str(c) for c in disabled) if disabled else None
        row["_rel_dir"] = str(d.relative_to(runs_root))
        out.append(row)
    return out


_ATTACK_PASSED = frozenset({"recovered", "bypassed", "accepted_invalid", "detected"})
_ATTACK_FAILED = frozenset({"not_recovered", "blocked", "enforced", "not_detected"})


def write_run_index(runs_root: Path, out: Path, git_commit: str = "unknown") -> dict:
    """Write the committed run index: one whitelisted row per run, failures included.

    `runs/` is gitignored, so the report cannot depend on it and still be reproducible from a clean
    clone. This file is the bridge: `evidence/extract_evidence.py` writes it from the live runs, and
    `lab.reporting.thesis` / `portfolio` read it. Rows are exactly what `scan_runs` returns, so both
    paths agree by construction and no observation payload (let alone a key) can reach the index.
    """
    rows = scan_runs(runs_root)
    doc = {"schema": "ecc-ra/run-index/1",
           "source": "runs/**/manifest.json — chỉ trường được phép (không payload quan sát)",
           "git_commit": git_commit,
           "count": len(rows),
           "runs": rows}
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return doc


def load_run_index(path: Path) -> list[dict] | None:
    """Rows of the committed run index, or None when it has not been extracted yet."""
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    rows = doc.get("runs") if isinstance(doc, dict) else None
    return rows if isinstance(rows, list) else None


def _attack_succeeded_from_outcome(m: dict) -> bool | None:
    if m.get("status") != "completed":
        return None
    outcome = m.get("outcome")
    if outcome in _ATTACK_PASSED:
        return True
    if outcome in _ATTACK_FAILED:
        return False
    return None


def track_summary(runs: list[dict]) -> dict:
    """track -> {status -> count}."""
    agg: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for r in runs:
        agg[r["track"] or "?"][r["status"] or "?"] += 1
    return {t: dict(v) for t, v in agg.items()}


def cve_summary(d7_dir: Path) -> dict:
    """status -> count over the CVE dossiers — every canonical status, including one nobody holds (0).

    `lab.cve.run_h.summarize_status` writes `summary.json` with the same total mapping, and the report's §6
    table is compared against it row by row. A sparse mapping would silently drop the row of a status that
    has just become empty (CVE-2019-9155 left `literature_only` in wave 14), which reads as "the status does
    not exist" instead of "nothing holds it any more". A status the dossiers really carry is still counted,
    so an unexpected value stays visible in the table instead of being skipped.
    """
    counts: dict[str, int] = {s: 0 for s in STATUS}
    for p in sorted(d7_dir.glob("CVE-*.json")):
        try:
            status = json.loads(p.read_text(encoding="utf-8"))["status"]
        except (OSError, json.JSONDecodeError, KeyError):
            continue
        counts[status] = counts.get(status, 0) + 1
    return counts


def _table(headers: list[str], rows: list[list[str]]) -> str:
    head = "| " + " | ".join(headers) + " |\n| " + " | ".join("---" for _ in headers) + " |\n"
    body = "".join("| " + " | ".join(str(c) for c in r) + " |\n" for r in rows)
    return head + body


def build_report(runs: list[dict], d7_dir: Path, registry_path: Path) -> str:
    """`runs` = rows from `scan_runs` (live) or `load_run_index` (committed) — same shape either way."""
    tsum = track_summary(runs)
    csum = cve_summary(d7_dir)
    # What the INDEX holds, not what the generator is able to show: "Hiện cả run failed/timed_out" read as
    # "there are failed/timed_out runs" while every committed row is `completed` (14C-15). The capability
    # ("mọi status được liệt kê") stays; the fact is computed from the rows, so it cannot go stale again.
    unfinished = [r for r in runs if (r.get("status") or "") != "completed"]
    statuses = ", ".join(f"`{s}`" for s in sorted({(r.get("status") or "?") for r in unfinished}))
    fact = (f"Hiện có **{len(unfinished)}** run không `completed` ({statuses})." if unfinished
            else f"Hiện không có run failed/timed_out nào trong {len(runs)} run đã commit.")
    listed = (f"gồm {len(unfinished)} run không `completed` ({statuses})" if unfinished
              else f"không có run failed/timed_out nào trong {len(runs)} run đã commit")
    parts = ["# Portfolio reproducibility report (L06)",
             "\nTổng hợp **chỉ từ artifact thật** (`evidence/run-index.json`, `data/public-corpus/`). "
             f"{fact} Không chứa private key — chỉ trạng thái/fingerprint."]
    # Runs by track (includes non-completed)
    parts.append("\n## Runs theo track\n")
    rows = [[t, sum(st.values()), json.dumps(st, ensure_ascii=False)] for t, st in sorted(tsum.items())]
    parts.append(_table(["track", "tổng run", "theo status"], rows) or "_(không có run)_\n")
    parts.append(f"\nTổng số run: **{len(runs)}**. Mọi status được liệt kê ({listed}).\n")
    # CVE dossiers
    parts.append("\n## CVE historical (D7)\n")
    parts.append(_table(["status", "số CVE"], [[k, v] for k, v in sorted(csum.items())]))
    parts.append(f"\nTổng: **{sum(csum.values())}** CVE.\n")
    # Corpus registry
    parts.append("\n## Corpus registry (D1–D8)\n")
    try:
        reg = json.loads(registry_path.read_text(encoding="utf-8"))
        rows = [[e["id"], e["label"], len(e.get("artifacts", []))] for e in reg["entries"]]
        parts.append(_table(["id", "label", "artifacts"], rows))
    except (OSError, json.JSONDecodeError, KeyError):
        parts.append("_(registry chưa sinh — chạy `lab.cve.run_h`)_\n")
    return "\n".join(parts) + "\n"


def _figures_markdown(fig_dir: Path) -> str:
    if not fig_dir.exists():
        return ""
    return "\n\n".join(f"![{p.stem}](figures/{p.name})" for p in sorted(fig_dir.glob("*.png")))


def committed_runs(root: Path) -> list[dict]:
    """The committed run index — the only run source the generated documents may use.

    `runs/` is gitignored, so a document that scanned it could not be rebuilt from a clean clone.
    """
    rows = load_run_index(Path(root) / RUN_INDEX)
    if rows is None:
        raise FileNotFoundError(f"chưa có {Path(root) / RUN_INDEX} — chạy `python evidence/extract_evidence.py`")
    return rows


def build_document(root: Path) -> str:
    """The exact text `write_report` writes, without the chart side effect.

    A test can therefore compare it with the committed `portfolio.md` — the same guarantee `test_thesis.py`
    gives `report.md` — without regenerating `docs/report/figures/`.
    """
    root = Path(root)
    text = build_report(committed_runs(root), root / "data" / "public-corpus" / "D7",
                        root / "data" / "public-corpus" / "registry.json")
    figs = _figures_markdown(root / "docs" / "report" / "figures")
    if figs:
        text += "\n## Biểu đồ\n" + figs + "\n"
    return text


def write_report(root: Path, out: Path | None = None) -> Path:
    out = out or root / "docs" / "report" / "portfolio.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    from lab.reporting.charts import write_charts
    write_charts(root)
    out.write_text(build_document(root), encoding="utf-8")
    return out


if __name__ == "__main__":
    print(write_report(Path(__file__).resolve().parents[2]))
