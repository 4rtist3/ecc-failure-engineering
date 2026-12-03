"""L06 (full) — portfolio reproducibility report, aggregated only from real artifacts.

Reads run manifests under runs/, the six CVE dossiers under data/public-corpus/D7/, and the
corpus registry. It surfaces only whitelisted manifest fields (run_id/track/profile/status/
outcome) — never raw observation payloads — so no private key can leak (same invariant as
lab/reporting/report.py). Runs with status failed/timed_out/cancelled are shown, not hidden.
"""

import json
from collections import defaultdict
from pathlib import Path

_RUN_FIELDS = ("run_id", "track", "profile", "status", "outcome")


def scan_runs(runs_root: Path) -> list[dict]:
    """Return one dict per run (whitelisted manifest fields). Dirs without a manifest are skipped."""
    out = []
    if not runs_root.exists():
        return out
    for d in sorted(p for p in runs_root.iterdir() if p.is_dir()):
        mf = d / "manifest.json"
        if not mf.exists():
            continue
        try:
            m = json.loads(mf.read_text())
        except (OSError, json.JSONDecodeError):
            continue
        out.append({k: m.get(k, "") for k in _RUN_FIELDS})
    return out


def track_summary(runs: list[dict]) -> dict:
    """track -> {status -> count}."""
    agg: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for r in runs:
        agg[r["track"] or "?"][r["status"] or "?"] += 1
    return {t: dict(v) for t, v in agg.items()}


def cve_summary(d7_dir: Path) -> dict:
    """status -> count over the six CVE dossiers."""
    counts: dict[str, int] = defaultdict(int)
    for p in sorted(d7_dir.glob("CVE-*.json")):
        try:
            counts[json.loads(p.read_text())["status"]] += 1
        except (OSError, json.JSONDecodeError, KeyError):
            continue
    return dict(counts)


def _table(headers: list[str], rows: list[list[str]]) -> str:
    head = "| " + " | ".join(headers) + " |\n| " + " | ".join("---" for _ in headers) + " |\n"
    body = "".join("| " + " | ".join(str(c) for c in r) + " |\n" for r in rows)
    return head + body


def build_report(runs_root: Path, d7_dir: Path, registry_path: Path) -> str:
    runs = scan_runs(runs_root)
    tsum = track_summary(runs)
    csum = cve_summary(d7_dir)
    parts = ["# Portfolio reproducibility report (L06)",
             "\nTổng hợp **chỉ từ artifact thật** (`runs/`, `data/public-corpus/`). Hiện cả run "
             "failed/timed_out. Không chứa private key — chỉ trạng thái/fingerprint."]
    # Runs by track (includes non-completed)
    parts.append("\n## Runs theo track\n")
    rows = [[t, sum(st.values()), json.dumps(st, ensure_ascii=False)] for t, st in sorted(tsum.items())]
    parts.append(_table(["track", "tổng run", "theo status"], rows) or "_(không có run)_\n")
    parts.append(f"\nTổng số run: **{len(runs)}**. Mọi status được liệt kê (gồm failed/timed_out).\n")
    # CVE dossiers
    parts.append("\n## CVE historical (D7)\n")
    parts.append(_table(["status", "số CVE"], [[k, v] for k, v in sorted(csum.items())]))
    parts.append(f"\nTổng: **{sum(csum.values())}** CVE.\n")
    # Corpus registry
    parts.append("\n## Corpus registry (D1–D7)\n")
    try:
        reg = json.loads(registry_path.read_text())
        rows = [[e["id"], e["label"], len(e.get("artifacts", []))] for e in reg["entries"]]
        parts.append(_table(["id", "label", "artifacts"], rows))
    except (OSError, json.JSONDecodeError, KeyError):
        parts.append("_(registry chưa sinh — chạy `lab.cve.run_h`)_\n")
    return "\n".join(parts) + "\n"


def write_report(root: Path, out: Path | None = None) -> Path:
    out = out or root / "docs" / "report" / "portfolio.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    text = build_report(root / "runs", root / "data" / "public-corpus" / "D7",
                        root / "data" / "public-corpus" / "registry.json")
    out.write_text(text)
    return out


if __name__ == "__main__":
    print(write_report(Path(__file__).resolve().parents[2]))
