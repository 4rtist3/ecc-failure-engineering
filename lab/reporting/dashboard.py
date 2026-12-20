"""V01/V02 — dashboard tĩnh, chỉ đọc, trên các run. Hiện MỌI run (kể cả failed/timed_out/cancelled),
liên kết tới bằng chứng của từng run, nhúng các biểu đồ sinh từ artifact, và escape HTML mọi giá trị
do run cung cấp.

Nguồn dữ liệu: `runs/` trực tiếp khi máy đo còn giữ nó; nếu không thì bản chỉ mục đã commit
`evidence/run-index.json`, để một bản clone sạch vẫn dựng được đúng các run đã sinh ra báo cáo.

Trang là progressive enhancement: mọi dòng run luôn nằm sẵn trong HTML (tắt JavaScript vẫn đọc được
toàn bộ bảng, không dòng nào bị ẩn sẵn). Lọc, sắp xếp, đổi sáng/tối chỉ là vanilla JS chạy phía trình
duyệt — không thư viện ngoài, không gọi mạng, không nút nào chạy run hay đổi profile/fault.
"""

from __future__ import annotations

import json
import struct
from collections import Counter
from html import escape
from pathlib import Path

from lab.reporting.portfolio import RUN_INDEX, load_run_index, scan_runs
from lab.reporting.safe_path import is_safe_rel

#: Bốn trạng thái bảng tổng hợp luôn nêu (kể cả khi bằng 0); trạng thái lạ nào khác được nối thêm.
STATUS_ORDER = ("completed", "failed", "timed_out", "cancelled")

#: Cột của bảng run: (khóa, nhãn tiếng Việt). Cột "evidence" không sắp xếp được — mọi ô đều giống nhau.
COLUMNS = (
    ("run_id", "Mã run"),
    ("track", "Track"),
    ("profile", "Profile"),
    ("status", "Trạng thái"),
    ("outcome", "Kết quả"),
    ("attack", "Tấn công thành công?"),
    ("evidence", "Bằng chứng"),
)

#: Những trường manifest được phép hiện trong phần chi tiết của một run (nhãn tiếng Việt + tên trường).
DETAIL_FIELDS = (
    ("created_at", "Thời điểm tạo"),
    ("sample_count", "Số mẫu"),
    ("source_type", "Loại nguồn"),
    ("curve", "Đường cong"),
    ("build", "Bản dựng"),
    ("disabled_control", "Control đã tắt"),
)

#: Nhãn tiếng Việt của mã outcome — cùng bảng chữ với `apps/dapp/src/lib/labRuns.ts` để hai giao diện
#: đọc giống nhau. Mã lạ thì hiện nguyên giá trị manifest (không đoán).
OUTCOME_VI = {
    "fixed_verified": "đã vá — tấn công bị chặn",
    "not_fixed": "chưa đủ — tấn công vẫn thành công",
    "attack_never_worked": "tấn công không thành công ngay từ đầu",
    "recovered": "hồi được khóa",
    "bypassed": "bỏ qua được kiểm tra",
    "accepted_invalid": "chữ ký không hợp lệ vẫn được nhận",
    "detected": "phát hiện rò rỉ timing",
    "blocked": "bị chặn",
    "enforced": "bị từ chối",
    "not_detected": "không phát hiện rò rỉ",
    "not_recovered": "không hồi được khóa",
}

#: Chú thích tiếng Việt cho các hình `lab.reporting.charts` sinh ra (tên tệp khi chưa biết).
FIGURE_VI = {
    "baseline-scaling.png": "Đường cơ sở ECDLP — công sức theo độ lớn đường cong",
    "corpus-coverage.png": "Độ phủ corpus D1–D7 theo trường của schema",
    "cve-status.png": "Trạng thái các CVE trong dossier D7",
    "track-e-success-vs-n.png": "Track E — tỷ lệ hồi khóa theo số mẫu N (sweep, có CI 95%)",
    "track-d-success-vs-q.png": "Track D — tỷ lệ thành công theo ngân sách truy vấn Q",
    "track-d-queries.png": "Track D — số truy vấn oracle, bản lỗi so với bản vá",
}

_SOURCE_VI = {
    "runs": "runs/**/manifest.json trên máy đo",
    "evidence": "evidence/run-index.json đã commit",
}

#: Token màu cho chế độ tối — dùng chung cho cả `@media (prefers-color-scheme: dark)` và nút đổi giao diện,
#: để hai nhánh không trôi khỏi nhau.
_DARK_TOKENS = ("--bg:#0b1120;--panel:#111a2e;--ink:#e7edf7;--muted:#9aa8bd;--line:#24314b;--head:#18233b;"
                "--accent:#8ab4ff;--ok:#34d399;--bad:#f87171;--warn:#fbbf24;--hover:#162038;"
                "--shadow:0 1px 2px rgba(0,0,0,.4),0 12px 32px rgba(0,0,0,.35)")

_CSS = f"""
:root{{color-scheme:light dark;--bg:#f5f7fa;--panel:#fff;--ink:#111827;--muted:#5a6577;--line:#dde3ea;
--head:#eef2f7;--accent:#1d4ed8;--ok:#047857;--bad:#b91c1c;--warn:#b45309;--hover:#f8fafc;
--shadow:0 1px 2px rgba(15,23,42,.06),0 10px 28px rgba(15,23,42,.07)}}
@media (prefers-color-scheme:dark){{:root:not([data-theme="light"]){{{_DARK_TOKENS}}}}}
html[data-theme="dark"]{{color-scheme:dark;{_DARK_TOKENS}}}
html[data-theme="light"]{{color-scheme:light}}
*{{box-sizing:border-box}}
body{{margin:0;background:var(--bg);color:var(--ink);
font:15px/1.55 ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif}}
main{{max-width:1180px;margin:0 auto;padding:2rem 1.25rem 3rem}}
h1{{font-size:1.7rem;line-height:1.25;margin:0 0 .35rem}}
h2{{font-size:1.15rem;margin:2rem 0 .75rem}}
h3{{font-size:.8rem;margin:0 0 .7rem;text-transform:uppercase;letter-spacing:.06em;color:var(--muted)}}
p{{margin:.4rem 0}}
code{{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.86em}}
a{{color:var(--accent)}}
.muted{{color:var(--muted)}}
.skip{{position:absolute;left:-9999px;top:0;background:var(--panel);padding:.5rem .75rem;z-index:10}}
.skip:focus{{left:0}}
:focus-visible{{outline:2px solid var(--accent);outline-offset:2px}}
.page-head{{display:flex;gap:1rem;align-items:flex-start;justify-content:space-between;flex-wrap:wrap}}
.lede{{color:var(--muted);max-width:74ch;margin:0}}
.cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(250px,1fr));gap:1rem}}
.card{{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:1rem;box-shadow:var(--shadow)}}
.big{{font-size:2.2rem;font-weight:700;line-height:1.1;margin:.1rem 0 .3rem;font-variant-numeric:tabular-nums}}
.bars{{list-style:none;margin:0;padding:0;display:grid;gap:.55rem}}
.bars li{{display:grid;grid-template-columns:auto 1fr auto;gap:.1rem .55rem;align-items:baseline}}
.bar-track{{grid-column:1/-1;height:.4rem;border-radius:999px;background:var(--line);overflow:hidden}}
.bar{{display:block;height:100%;border-radius:999px;background:var(--accent)}}
.bars li.ok .bar{{background:var(--ok)}}
.bars li.bad .bar{{background:var(--bad)}}
.bars li.muted .bar{{background:var(--muted)}}
.num{{font-weight:700;font-variant-numeric:tabular-nums}}
.name{{color:var(--muted);overflow-wrap:anywhere}}
.pct{{color:var(--muted);font-variant-numeric:tabular-nums}}
.toolbar{{display:flex;flex-wrap:wrap;gap:.75rem 1rem;align-items:flex-end;background:var(--panel);
border:1px solid var(--line);border-radius:12px;padding:.85rem 1rem;margin:.75rem 0}}
.toolbar .field{{display:flex;flex-direction:column;gap:.25rem}}
.toolbar label{{font-size:.8rem;color:var(--muted)}}
.toolbar input,.toolbar select{{font:inherit;padding:.4rem .5rem;border:1px solid var(--line);border-radius:8px;
background:var(--panel);color:var(--ink);min-width:10rem}}
.ghost{{font:inherit;padding:.45rem .8rem;border:1px solid var(--line);border-radius:8px;background:var(--panel);
color:var(--ink);cursor:pointer}}
.ghost:hover{{border-color:var(--accent);color:var(--accent)}}
.count{{color:var(--muted);font-size:.9rem;margin:.5rem 0}}
.note{{color:var(--muted);font-size:.9rem}}
.table-wrap{{background:var(--panel);border:1px solid var(--line);border-radius:12px;overflow-x:auto;
box-shadow:var(--shadow)}}
table{{border-collapse:separate;border-spacing:0;width:100%;font-size:14px}}
caption{{caption-side:top;text-align:left;padding:.75rem 1rem;color:var(--muted);font-size:.85rem}}
th,td{{padding:.5rem .7rem;text-align:left;vertical-align:top;border-bottom:1px solid var(--line)}}
th+th,td+td{{border-left:1px solid var(--line)}}
thead th{{position:sticky;top:0;z-index:1;background:var(--head);font-size:.78rem;letter-spacing:.03em;
text-transform:uppercase;color:var(--muted);white-space:nowrap}}
.sort{{font:inherit;color:inherit;text-transform:inherit;letter-spacing:inherit;background:none;border:0;
padding:0;margin:0;cursor:pointer;display:flex;align-items:center;gap:.35rem;width:100%;text-align:left}}
.sort:hover{{color:var(--accent)}}
.arrow{{opacity:.5;font-size:.8em}}
tr.run>td{{border-bottom:0}}
tr.run:hover>td{{background:var(--hover)}}
tr.more>td{{padding-top:0}}
tr.more summary{{cursor:pointer;color:var(--accent);font-size:.85rem}}
dl.fields{{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:.55rem 1.25rem;
margin:.65rem 0 .25rem}}
dl.fields dt{{font-size:.78rem;color:var(--muted)}}
dl.fields dd{{margin:0;overflow-wrap:anywhere}}
.key{{font-family:ui-monospace,monospace;font-size:.72rem;opacity:.75}}
.s-completed{{color:var(--ok)}}
.s-failed,.s-timed_out,.s-cancelled{{color:var(--bad);font-weight:600}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:1rem}}
figure{{margin:0;background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:.6rem;
box-shadow:var(--shadow)}}
img{{max-width:100%;height:auto;display:block;border-radius:8px;background:var(--head)}}
figcaption{{color:var(--muted);font-size:.82rem;padding-top:.4rem}}
.file{{font-family:ui-monospace,monospace;font-size:.75rem;opacity:.8}}
.page-foot{{margin-top:2.5rem;padding-top:1rem;border-top:1px solid var(--line);color:var(--muted);font-size:.85rem}}
[hidden]{{display:none !important}}
.js-only{{display:none}}
.js .js-only{{display:block}}
.js .js-only{{display:revert}}
.js .sort{{display:flex}}
.js .sort-label{{display:none}}
@media print{{
:root{{--bg:#fff;--panel:#fff;--ink:#000;--muted:#444;--line:#999;--head:#eee;--accent:#000;--hover:transparent}}
body{{background:#fff;color:#000;font-size:11pt}}
.js-only,.skip{{display:none !important}}
.js .sort-label{{display:inline !important}}
main{{max-width:none;padding:0}}
.card,.table-wrap,figure{{box-shadow:none;break-inside:avoid}}
.table-wrap{{overflow:visible}}
thead{{display:table-header-group}}
tr{{break-inside:avoid}}
details::details-content{{content-visibility:visible}}
a[href]::after{{content:" (" attr(href) ")"}}
}}
"""

#: Chạy sớm trong <head> để không nháy giao diện khi người dùng đã chọn sáng/tối ở lần trước.
_HEAD_JS = ('try{var t=window.localStorage.getItem("ecc-dashboard-theme");'
            'if(t==="dark"||t==="light"){document.documentElement.setAttribute("data-theme",t);}}catch(e){}')

_JS = """
(function () {
  "use strict";
  var doc = document;
  var root = doc.documentElement;
  var table = doc.getElementById("runs");
  var q = doc.getElementById("q");
  var fTrack = doc.getElementById("f-track");
  var fProfile = doc.getElementById("f-profile");
  var fStatus = doc.getElementById("f-status");
  var reset = doc.getElementById("reset");
  var count = doc.getElementById("count");
  var empty = doc.getElementById("empty");
  var theme = doc.getElementById("theme");

  /* Bỏ dấu tiếng Việt để gõ "khong" vẫn khớp "không". */
  function fold(s) {
    s = String(s).toLowerCase();
    if (s.normalize) { s = s.normalize("NFD").replace(/[\\u0300-\\u036f]/g, ""); }
    return s.replace(/\\u0111/g, "d");
  }

  if (table && table.tBodies.length) {
    var tbody = table.tBodies[0];
    var groups = [];
    var cur = null;
    Array.prototype.forEach.call(tbody.rows, function (tr) {
      if (tr.classList.contains("empty")) { return; }
      if (tr.classList.contains("more") && cur) { cur.extra.push(tr); return; }
      cur = { main: tr, extra: [], i: groups.length, hay: null };
      groups.push(cur);
    });
    var original = groups.slice();
    var total = groups.length;

    function hay(g) {
      if (g.hay === null) {
        var parts = [g.main.textContent || ""];
        g.extra.forEach(function (tr) {
          Array.prototype.forEach.call(tr.querySelectorAll("dd"), function (dd) { parts.push(dd.textContent || ""); });
        });
        g.hay = fold(parts.join(" "));
      }
      return g.hay;
    }

    function apply() {
      var term = fold(q ? q.value.trim() : "");
      var t = fTrack ? fTrack.value : "";
      var p = fProfile ? fProfile.value : "";
      var s = fStatus ? fStatus.value : "";
      var shown = 0;
      groups.forEach(function (g) {
        var ok = (!t || g.main.getAttribute("data-track") === t) &&
                 (!p || g.main.getAttribute("data-profile") === p) &&
                 (!s || g.main.getAttribute("data-status") === s) &&
                 (!term || hay(g).indexOf(term) !== -1);
        g.main.hidden = !ok;
        g.extra.forEach(function (tr) { tr.hidden = !ok; });
        if (ok) { shown += 1; }
      });
      if (count) { count.textContent = "Hiện " + shown + " / " + total + " run"; }
      if (empty) { empty.hidden = shown !== 0; }
    }

    var collator = (typeof Intl !== "undefined" && Intl.Collator)
      ? new Intl.Collator("vi", { numeric: true, sensitivity: "base" }) : null;
    function cmp(a, b) {
      if (collator) { return collator.compare(a, b); }
      return a < b ? -1 : (a > b ? 1 : 0);
    }
    function key(g, col) {
      var c = g.main.cells[col];
      return c ? (c.textContent || "").trim() : "";
    }
    function reorder() {
      var frag = doc.createDocumentFragment();
      groups.forEach(function (g) {
        frag.appendChild(g.main);
        g.extra.forEach(function (tr) { frag.appendChild(tr); });
      });
      tbody.appendChild(frag);
    }
    function sortBy(col, dir) {
      groups.sort(function (a, b) { return cmp(key(a, col), key(b, col)) || (a.i - b.i); });
      if (dir === "desc") { groups.reverse(); }
      reorder();
    }

    var ths = table.querySelectorAll("thead th[data-col]");
    Array.prototype.forEach.call(ths, function (th) {
      var btn = th.querySelector("button");
      var arrow = th.querySelector(".arrow");
      if (arrow) { arrow.textContent = "\\u21C5"; }
      if (!btn) { return; }
      btn.addEventListener("click", function () {
        var col = parseInt(th.getAttribute("data-col"), 10);
        var dir = th.getAttribute("aria-sort") === "ascending" ? "desc" : "asc";
        Array.prototype.forEach.call(ths, function (other) {
          other.setAttribute("aria-sort", "none");
          var a = other.querySelector(".arrow");
          if (a) { a.textContent = "\\u21C5"; }
        });
        th.setAttribute("aria-sort", dir === "asc" ? "ascending" : "descending");
        if (arrow) { arrow.textContent = dir === "asc" ? "\\u25B2" : "\\u25BC"; }
        sortBy(col, dir);
      });
    });

    if (reset) {
      reset.addEventListener("click", function () {
        if (q) { q.value = ""; }
        [fTrack, fProfile, fStatus].forEach(function (el) { if (el) { el.value = ""; } });
        Array.prototype.forEach.call(ths, function (th) {
          th.setAttribute("aria-sort", "none");
          var a = th.querySelector(".arrow");
          if (a) { a.textContent = "\\u21C5"; }
        });
        groups = original.slice();
        reorder();
        apply();
      });
    }

    if (q) { q.addEventListener("input", apply); }
    [fTrack, fProfile, fStatus].forEach(function (el) { if (el) { el.addEventListener("change", apply); } });
    apply();

    /* Khi in, mở phần chi tiết của những run đang hiện để bản in không mất trường. */
    var opened = [];
    window.addEventListener("beforeprint", function () {
      opened = [];
      groups.forEach(function (g) {
        if (g.main.hidden) { return; }
        g.extra.forEach(function (tr) {
          var d = tr.querySelector("details");
          if (d && !d.open) { d.open = true; opened.push(d); }
        });
      });
    });
    window.addEventListener("afterprint", function () {
      opened.forEach(function (d) { d.open = false; });
      opened = [];
    });
  }

  if (theme) {
    theme.addEventListener("click", function () {
      var now = root.getAttribute("data-theme");
      var dark = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
      var next = now === "dark" ? "light" : (now === "light" ? "dark" : (dark ? "light" : "dark"));
      root.setAttribute("data-theme", next);
      try { window.localStorage.setItem("ecc-dashboard-theme", next); } catch (e) { /* bộ nhớ bị chặn */ }
    });
  }

  /* Chỉ khi script chạy xong mới bật các điều khiển: hỏng JS thì không có nút chết. */
  root.classList.add("js");
})();
"""


def _rows(runs_root: Path) -> tuple[list[dict], str]:
    """(rows, nguồn) — live manifests if there are any, else the committed index (a clean clone has no `runs/`)."""
    rows = scan_runs(runs_root)
    if rows:
        return rows, "runs"
    return load_run_index(Path(runs_root).resolve().parent / RUN_INDEX) or [], "evidence"


def _png_size(path: Path) -> tuple[int, int] | None:
    """(rộng, cao) đọc từ chunk IHDR — để thẻ <img> giữ chỗ đúng kích thước, khỏi nhảy bố cục khi tải."""
    try:
        head = path.read_bytes()[:24]
    except OSError:
        return None
    if len(head) < 24 or head[:8] != b"\x89PNG\r\n\x1a\n" or head[12:16] != b"IHDR":
        return None
    width, height = struct.unpack(">II", head[16:24])
    return (width, height) if 0 < width <= 20000 and 0 < height <= 20000 else None


def _figures(dash_fig: Path) -> str:
    if not dash_fig.exists():
        return ""
    items = []
    for p in sorted(dash_fig.glob("*.png")):
        name = escape(p.stem)
        caption = escape(FIGURE_VI.get(p.name, p.stem))
        size = _png_size(p)
        dims = f' width="{size[0]}" height="{size[1]}"' if size else ""
        items.append(f'<figure><img src="figures/{name}.png" alt="{caption}"{dims} loading="lazy" '
                     f'decoding="async" /><figcaption>{caption} <span class="file">{name}.png</span></figcaption></figure>')
    return ('<section id="charts" aria-labelledby="h-charts"><h2 id="h-charts">Biểu đồ từ artifact</h2>'
            '<div class="grid">' + "".join(items) + "</div></section>")


def _cell(value: str, cls: str = "") -> str:
    """One table cell; `cls` is an optional CSS class (the caller passes it already escaped)."""
    return f'<td class="{cls}">{value}</td>' if cls else f"<td>{value}</td>"


def _attack_state(value) -> str:
    """`yes` / `no` / `unknown` — đúng quy tắc của ô "tấn công thành công?" (run hỏng không kết luận gì)."""
    return "unknown" if value in ("", None) else ("yes" if value else "no")


def _display(value) -> str:
    """Giá trị hiển thị của một trường manifest (chưa escape). Rỗng/None thành dấu gạch ngang."""
    if value is None or value == "":
        return "—"
    if isinstance(value, bool):
        return "có" if value else "không"
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False, sort_keys=True)
    return str(value)


def _width(n: int, total: int) -> str:
    """Chiều rộng thanh tỉ lệ — suy ra từ dữ liệu, không gõ tay."""
    return "0%" if not total else f"{n * 100 / total:.1f}%"


def _pct(n: int, total: int) -> str:
    """Phần trăm hiển thị, dấu thập phân kiểu Việt Nam."""
    if not total:
        return "0%"
    return f"{n * 100 / total:.1f}".rstrip("0").rstrip(".").replace(".", ",") + "%"


def _stat(key: str, name: str, n: int, total: int, tone: str = "") -> str:
    """Một dòng thống kê: thanh tỉ lệ + số đếm + tên + phần trăm (số đếm là số nguyên suy từ dữ liệu)."""
    cls = f' class="{tone}"' if tone else ""
    return (f'<li data-stat="{escape(key)}"{cls}>'
            f'<span class="bar-track" aria-hidden="true"><span class="bar" style="width:{_width(n, total)}"></span></span>'
            f'<span class="num">{n}</span><span class="name">{escape(name)}</span>'
            f'<span class="pct">{_pct(n, total)}</span></li>')


def _status_names(counts: Counter) -> list[str]:
    """Bốn trạng thái quen thuộc trước (kể cả khi bằng 0), rồi tới trạng thái lạ nào có trong dữ liệu."""
    return list(STATUS_ORDER) + sorted(s for s in counts if s not in STATUS_ORDER)


def _tone(status: str) -> str:
    return "ok" if status == "completed" else ("bad" if status in ("failed", "timed_out", "cancelled") else "")


def _summary(runs: list[dict], base: str) -> str:
    """Thẻ tóm tắt: tổng số run, theo trạng thái, theo track, và tấn công thành công / không / chưa quyết định."""
    total = len(runs)
    statuses = Counter(str(r.get("status", "")) for r in runs)
    tracks = Counter(str(r.get("track", "")) for r in runs)
    attacks = Counter(_attack_state(r.get("attack_succeeded")) for r in runs)
    source = _SOURCE_VI.get(base, base)
    cards = [
        f'<div class="card"><h3>Tổng quan</h3><p class="big" data-stat="total">{total}</p>'
        f'<p class="muted">run trong bằng chứng · nguồn: <code>{escape(source)}</code></p></div>',
        '<div class="card"><h3>Theo trạng thái</h3><ul class="bars">'
        + "".join(_stat(f"status:{s}", s or "—", statuses.get(s, 0), total, _tone(s)) for s in _status_names(statuses))
        + "</ul></div>",
        '<div class="card"><h3>Theo track</h3><ul class="bars">'
        + "".join(_stat(f"track:{t}", t or "—", tracks[t], total) for t in sorted(tracks))
        + "</ul></div>",
        '<div class="card"><h3>Tấn công</h3><ul class="bars">'
        + _stat("attack:yes", "Tấn công thành công", attacks.get("yes", 0), total, "bad")
        + _stat("attack:no", "Bị chặn", attacks.get("no", 0), total, "ok")
        + _stat("attack:unknown", "Chưa quyết định", attacks.get("unknown", 0), total, "muted")
        + "</ul></div>",
    ]
    return "".join(cards)


def _head() -> str:
    """Hàng tiêu đề: mỗi cột sắp xếp được mang `aria-sort` và một nút (nút chỉ hiện khi có JS)."""
    cells = []
    for i, (key, label) in enumerate(COLUMNS):
        if key == "evidence":
            cells.append(f'<th scope="col">{escape(label)}</th>')
            continue
        cells.append(f'<th scope="col" aria-sort="none" data-col="{i}">'
                     f'<button type="button" class="sort js-only" data-col="{i}">{escape(label)}'
                     f'<span class="arrow" aria-hidden="true"></span></button>'
                     f'<span class="sort-label">{escape(label)}</span></th>')
    return "<tr>" + "".join(cells) + "</tr>"


def _options(values: list[str]) -> str:
    return '<option value="">Tất cả</option>' + "".join(
        f'<option value="{escape(v)}">{escape(v)}</option>' for v in values)


def _filters(runs: list[dict]) -> str:
    """Thanh lọc phía trình duyệt; các lựa chọn lấy từ chính dữ liệu run (không gõ tay danh sách)."""
    tracks = sorted({str(r.get("track", "")) for r in runs} - {""})
    profiles = sorted({str(r.get("profile", "")) for r in runs} - {""})
    present = Counter(str(r.get("status", "")) for r in runs)
    statuses = [s for s in _status_names(present) if s and present[s]]  # chỉ trạng thái thật sự có run
    return ('<div class="toolbar js-only" role="search" aria-label="Lọc danh sách run">'
            '<div class="field"><label for="q">Tìm kiếm</label>'
            '<input type="search" id="q" placeholder="mã run, kết quả, đường cong…" autocomplete="off"></div>'
            f'<div class="field"><label for="f-track">Track</label><select id="f-track">{_options(tracks)}</select></div>'
            f'<div class="field"><label for="f-profile">Profile</label><select id="f-profile">{_options(profiles)}</select></div>'
            f'<div class="field"><label for="f-status">Trạng thái</label><select id="f-status">{_options(statuses)}</select></div>'
            '<button type="button" id="reset" class="ghost">Đặt lại</button></div>')


def _evidence_link(rel: str, base: str, root: Path) -> str:
    """Ô "bằng chứng" của một run: liên kết tới thư mục bằng chứng, hoặc nói rõ vì sao không có liên kết.

    `../../{base}/{rel}/` là đường dẫn TƯƠNG ĐỐI so với trang (`<root>/runtime/dashboard/index.html`), nên nó
    chỉ được phát khi `root / base / rel` thật sự là một thư mục trên đĩa: `evidence/run-index.json` liệt kê cả
    những run chưa được xuất bằng chứng (78/90 run hiện tại), và một liên kết tới thư mục không tồn tại là một
    404 im lặng. Đường dẫn không nằm gọn trong `runs/` vẫn bị chặn trước, như mọi khi.
    """
    if not is_safe_rel(rel):
        return '<span class="muted">—</span>'
    try:
        published = (root / base / rel).is_dir()
    except (OSError, ValueError):  # đường dẫn mà OS từ chối (ví dụ byte NUL trong `_rel_dir` đã commit)
        published = False
    if not published:
        return '<span class="muted">chưa xuất bằng chứng</span>'
    return f'<a href="../../{base}/{escape(rel)}/">bằng chứng</a>'


def _details(r: dict) -> str:
    """Các trường được phép của một run, mọi giá trị đều escape."""
    items = [f'<div class="field"><dt>{escape(label)} <span class="key">{escape(key)}</span></dt>'
             f'<dd>{escape(_display(r.get(key)))}</dd></div>' for key, label in DETAIL_FIELDS]
    gloss = OUTCOME_VI.get(str(r.get("outcome", "")))
    if gloss:
        items.append(f'<div class="field"><dt>Ý nghĩa kết quả</dt><dd>{escape(gloss)}</dd></div>')
    return "".join(items)


def _run_rows(runs: list[dict], base: str, root: Path) -> str:
    rows = []
    for r in runs:
        rid = escape(str(r.get("run_id", "")))
        track = escape(str(r.get("track", "")))
        profile = escape(str(r.get("profile", "")))
        status = escape(str(r.get("status", "")))
        hit = r.get("attack_succeeded")
        hit_cell = "—" if hit in ("", None) else ("có" if hit else "không")
        rel = str(r.get("_rel_dir") or r.get("run_id", ""))
        # the `.s-timed_out/.s-failed/.s-cancelled` rules above style this cell — the class has to be on the element
        cells = [_cell(rid), _cell(track), _cell(profile), _cell(status, f"s-{status}"),
                 _cell(escape(str(r.get("outcome", "")))), _cell(hit_cell), _cell(_evidence_link(rel, base, root))]
        rows.append(f'<tr class="run" data-track="{track}" data-profile="{profile}" data-status="{status}">'
                    + "".join(cells) + "</tr>")
        rows.append(f'<tr class="more"><td colspan="{len(COLUMNS)}"><details><summary>Chi tiết kỹ thuật</summary>'
                    f'<dl class="fields">{_details(r)}</dl></details></td></tr>')
    return "\n".join(rows) or f'<tr class="empty"><td colspan="{len(COLUMNS)}">Chưa có run nào.</td></tr>'


def build_dashboard(runs_root: Path, dash_fig: Path | None = None) -> str:
    runs, base = _rows(runs_root)
    # the page lives at <root>/runtime/dashboard/index.html, so `../../<base>/<rel>/` names <root>/<base>/<rel>
    root = Path(runs_root).resolve().parent
    body = _run_rows(runs, base, root)
    charts = _figures(dash_fig) if dash_fig else ""
    source = _SOURCE_VI.get(base, base)
    return f"""<!doctype html>
<html lang="vi"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>Dashboard run (chỉ đọc) — ECC lab</title>
<script>{_HEAD_JS}</script>
<style>{_CSS}</style>
</head>
<body><a class="skip" href="#runs">Chuyển tới bảng run</a>
<main>
<header class="page-head">
<div>
<h1>Dashboard run (chỉ đọc)</h1>
<p class="lede">Tổng hợp <strong>{len(runs)}</strong> run từ <code>{escape(source)}</code>. Hiện cả run
failed/timed_out/cancelled — không lọc bỏ bằng chứng xấu. Trang chỉ đọc: không nút chạy run, không điều khiển
profile hay fault, không gọi mạng.</p>
</div>
<button type="button" id="theme" class="ghost js-only">Đổi giao diện sáng/tối</button>
</header>
<section id="summary" aria-labelledby="h-summary">
<h2 id="h-summary">Tóm tắt</h2>
<div class="cards">{_summary(runs, base)}</div>
</section>
<section id="runs-section" aria-labelledby="h-runs">
<h2 id="h-runs">Danh sách run</h2>
{_filters(runs)}
<noscript><p class="note">JavaScript đang tắt: bảng vẫn hiện đủ mọi run, chỉ không có lọc và sắp xếp.</p></noscript>
<p id="count" class="count" role="status">Hiện {len(runs)} / {len(runs)} run</p>
<div class="table-wrap">
<table id="runs">
<caption>Mọi run trong bằng chứng, kể cả failed/timed_out/cancelled; mọi con số lấy từ manifest, không gõ tay.</caption>
<thead>{_head()}</thead>
<tbody>
{body}
</tbody></table>
</div>
<p id="empty" class="note" hidden>Không có run nào khớp bộ lọc.</p>
</section>
{charts}
<footer class="page-foot">
<p>Trang tĩnh sinh bởi <code>lab.reporting.dashboard</code>. Chỉ đọc: không nút chạy run, không gọi mạng,
không chứa khóa riêng — chỉ những trường manifest được phép.</p>
</footer>
</main>
<script>{_JS}</script>
</body></html>
"""


def write_dashboard(runs_root: Path, out: Path | None = None) -> Path:
    root = Path(runs_root).resolve().parent
    out = out or root / "runtime" / "dashboard" / "index.html"
    out.parent.mkdir(parents=True, exist_ok=True)
    from lab.reporting.charts import write_charts
    write_charts(root, doc=False)  # dashboard copy only: never rewrite the committed docs/report/figures PNGs
    # trang khai báo `<meta charset="utf-8">` và giờ chứa tiếng Việt có dấu: ghi đúng UTF-8, không theo locale
    out.write_text(build_dashboard(runs_root, out.parent / "figures"), encoding="utf-8")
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
