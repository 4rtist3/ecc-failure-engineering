"""V01/V02 — read-only static dashboard over the runs. Shows every run (incl failed/timed_out),
links to each run's report, embeds the charts generated from artifacts, and HTML-escapes all
run-supplied values.

Live `runs/` when the measuring host still has it; otherwise the committed `evidence/run-index.json`,
so a clean clone still renders the runs that produced the committed report.
"""

from html import escape
import json
from pathlib import Path

from lab.reporting.portfolio import RUN_INDEX, load_run_index, scan_runs


def _rows(runs_root: Path) -> tuple[list[dict], str]:
    """(rows, nguồn) — live manifests if there are any, else the committed index (a clean clone has no `runs/`)."""
    rows = scan_runs(runs_root)
    if rows:
        return rows, "runs"
    return load_run_index(Path(runs_root).resolve().parent / RUN_INDEX) or [], "evidence"


def _figures(dash_fig: Path) -> str:
    if not dash_fig.exists():
        return ""
    items = []
    for p in sorted(dash_fig.glob("*.png")):
        name = escape(p.stem)
        items.append(f'<figure><img src="figures/{name}.png" alt="{name}" loading="lazy" />'
                     f'<figcaption>{name}</figcaption></figure>')
    return '<section id="charts"><h2>Biểu đồ từ artifact</h2><div class="grid">' + "".join(items) + "</div></section>"


def _cell(value: str, cls: str = "") -> str:
    """One table cell; `cls` is an optional CSS class (the caller passes it already escaped)."""
    return f'<td class="{cls}">{value}</td>' if cls else f"<td>{value}</td>"


def build_dashboard(runs_root: Path, dash_fig: Path | None = None) -> str:
    runs, base = _rows(runs_root)
    rows = []
    for r in runs:
        rid = escape(str(r["run_id"]))
        rel = escape(str(r.get("_rel_dir", rid)))
        hit = r.get("attack_succeeded")
        hit_cell = "—" if hit in ("", None) else ("có" if hit else "không")
        status = escape(str(r["status"]))
        # the `.s-timed_out/.s-failed/.s-cancelled` rules above style this cell — the class has to be on the element
        cells = [_cell(rid), _cell(escape(str(r["track"]))), _cell(escape(str(r["profile"]))),
                 _cell(status, f"s-{status}"), _cell(escape(str(r["outcome"]))), _cell(hit_cell),
                 _cell(f'<a href="../../{base}/{rel}/">evidence</a>')]
        rows.append("<tr>" + "".join(cells) + "</tr>")
    body = "\n".join(rows) or '<tr><td colspan="7">no runs</td></tr>'
    charts = _figures(dash_fig) if dash_fig else ""
    return f"""<!doctype html>
<html lang="vi"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ECC lab — runs (read-only)</title>
<style>
:root{{color-scheme:light dark;--ink:#111827;--muted:#6b7280;--line:#e5e7eb;--panel:#fff}}
*{{box-sizing:border-box}}body{{font-family:ui-sans-serif,system-ui,sans-serif;margin:0;background:#f8fafc;color:var(--ink)}}
main{{max-width:1100px;margin:0 auto;padding:2rem 1.25rem}}h1{{font-size:1.6rem;margin:0 0 .25rem}}
p{{color:var(--muted)}}table{{border-collapse:collapse;width:100%;background:var(--panel);font-size:14px}}
td,th{{border:1px solid var(--line);padding:6px 9px;text-align:left}}th{{background:#f1f5f9}}
.s-timed_out,.s-failed,.s-cancelled{{color:#b91c1c;font-weight:600}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:1rem}}
figure{{margin:0;background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:.5rem}}
img{{max-width:100%;height:auto;display:block}}figcaption{{color:var(--muted);font-size:12px;padding-top:.35rem}}
code{{font-family:ui-monospace,monospace;font-size:12px}}
</style></head>
<body><main>
<h1>Runs (read-only)</h1>
<p>Tổng: {len(runs)} run. Hiện cả run failed/timed_out/cancelled. Chỉ đọc; không có nút bật lỗi.</p>
<table><thead><tr><th>run_id</th><th>track</th><th>profile</th><th>status</th><th>outcome</th><th>tấn công thành công?</th><th>evidence</th></tr></thead>
<tbody>
{body}
</tbody></table>
{charts}
</main></body></html>
"""


def write_dashboard(runs_root: Path, out: Path | None = None) -> Path:
    root = Path(runs_root).resolve().parent
    out = out or root / "runtime" / "dashboard" / "index.html"
    out.parent.mkdir(parents=True, exist_ok=True)
    from lab.reporting.charts import write_charts
    write_charts(root)
    out.write_text(build_dashboard(runs_root, out.parent / "figures"))
    return out


RUN_FIELDS = ("run_id", "track", "profile", "status", "outcome", "sample_count", "controls", "disabled_control",
              "created_at", "source_type", "curve", "build", "attack_succeeded")


def write_lab_bundle(runs_root: Path, out_dir: Path) -> Path:
    """JSON (+ figures) the DApp's read-only "Kết quả lab" tab reads: one row per run, failures kept."""
    from datetime import UTC, datetime

    out_dir.mkdir(parents=True, exist_ok=True)
    indexed, base = _rows(runs_root)
    rows = [{k: r.get(k) for k in RUN_FIELDS} for r in indexed]
    from lab.reporting.charts import DASH_FIGURES, DOC_FIGURES

    figures = []
    src = DASH_FIGURES if DASH_FIGURES.exists() else DOC_FIGURES
    fig_dir = out_dir / "figures"
    fig_dir.mkdir(exist_ok=True)
    for p in sorted(src.glob("*.png")):
        (fig_dir / p.name).write_bytes(p.read_bytes())
        figures.append(p.name)
    out = out_dir / "lab-runs.json"
    source = "runs/**/manifest.json (read-only)" if base == "runs" else "evidence/run-index.json (read-only)"
    out.write_text(json.dumps({"generated_at": datetime.now(UTC).isoformat(), "source": source,
                               "runs": rows, "figures": figures}, indent=1) + "\n")
    return out


if __name__ == "__main__":
    import argparse
    import sys

    root = Path(__file__).resolve().parents[2]
    ap = argparse.ArgumentParser(prog="lab.reporting.dashboard")
    ap.add_argument("--bundle", type=Path, help="also write <dir>/lab-runs.json + figures for the DApp")
    a = ap.parse_args()
    print(write_dashboard(root / "runs", root / "runtime" / "dashboard" / "index.html"))
    if a.bundle:
        print(write_lab_bundle(root / "runs", root / a.bundle))
    sys.exit(0)
