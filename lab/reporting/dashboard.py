"""V01/V02 — read-only static dashboard over runs/. Shows every run (incl failed/timed_out),
links to each run's report, and HTML-escapes all run-supplied values.
"""

from html import escape
from pathlib import Path

from lab.reporting.portfolio import scan_runs


def build_dashboard(runs_root: Path) -> str:
    runs = scan_runs(runs_root)
    rows = []
    for r in runs:
        rid = escape(str(r["run_id"]))
        cells = [rid, escape(str(r["track"])), escape(str(r["profile"])),
                 escape(str(r["status"])), escape(str(r["outcome"])),
                 f'<a href="{rid}/report.md">report</a>']
        rows.append("<tr>" + "".join(f"<td>{c}</td>" for c in cells) + "</tr>")
    body = "\n".join(rows) or '<tr><td colspan="6">no runs</td></tr>'
    return f"""<!doctype html>
<html lang="vi"><head><meta charset="utf-8">
<title>ECC lab — runs (read-only)</title>
<style>body{{font-family:system-ui,sans-serif;margin:2rem}}table{{border-collapse:collapse}}
td,th{{border:1px solid #ccc;padding:4px 8px;font-size:14px}}
.s-timed_out,.s-failed,.s-cancelled{{color:#b00}}</style></head>
<body><h1>Runs (read-only)</h1>
<p>Tổng: {len(runs)} run. Hiện cả run failed/timed_out/cancelled. Chỉ đọc; không có nút bật lỗi.</p>
<table><thead><tr><th>run_id</th><th>track</th><th>profile</th><th>status</th><th>outcome</th><th>evidence</th></tr></thead>
<tbody>
{body}
</tbody></table></body></html>
"""


def write_dashboard(runs_root: Path, out: Path | None = None) -> Path:
    out = out or Path(runs_root).resolve().parents[0] / "runtime" / "dashboard" / "index.html"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(build_dashboard(runs_root))
    return out


if __name__ == "__main__":
    root = Path(__file__).resolve().parents[2]
    print(write_dashboard(root / "runs", root / "runtime" / "dashboard" / "index.html"))
