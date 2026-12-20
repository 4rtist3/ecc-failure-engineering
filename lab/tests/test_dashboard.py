"""V01/V02 — read-only dashboard + traversal-safe artifact resolver."""

import json
import os
import re
import struct
from html import escape
from pathlib import Path

from lab.reporting.dashboard import build_dashboard
from lab.reporting.safe_path import is_safe_rel, resolve_artifact


def _mk_run(runs: Path, run_id: str, status: str):
    d = runs / run_id
    d.mkdir(parents=True)
    (d / "manifest.json").write_text(json.dumps({
        "run_id": run_id, "track": "F", "profile": "standard", "status": status, "outcome": "x"}))
    (d / "metrics.json").write_text("{}")
    return d


def test_resolve_rejects_dotdot(tmp_path):
    runs = tmp_path / "runs"; _mk_run(runs, "A-1", "completed")
    assert resolve_artifact(runs, "A-1", "../../etc/passwd") is None
    assert resolve_artifact(runs, "../..", "metrics.json") is None


def test_resolve_rejects_absolute(tmp_path):
    runs = tmp_path / "runs"; _mk_run(runs, "A-1", "completed")
    assert resolve_artifact(runs, "A-1", "/etc/passwd") is None


def test_resolve_rejects_symlink_escape(tmp_path):
    runs = tmp_path / "runs"; d = _mk_run(runs, "A-1", "completed")
    secret = tmp_path / "secret.txt"; secret.write_text("x")
    link = d / "evil"
    os.symlink(secret, link)
    assert resolve_artifact(runs, "A-1", "evil") is None


def test_resolve_allows_inside(tmp_path):
    runs = tmp_path / "runs"; _mk_run(runs, "A-1", "completed")
    p = resolve_artifact(runs, "A-1", "metrics.json")
    assert p is not None and p.name == "metrics.json" and p.exists()


def test_is_safe_rel():
    assert is_safe_rel("metrics.json") is True
    assert is_safe_rel("../x") is False
    assert is_safe_rel("/abs") is False
    assert is_safe_rel("a/../../b") is False


def test_dashboard_lists_timed_out_run(tmp_path):
    runs = tmp_path / "runs"
    _mk_run(runs, "A-1", "completed")
    _mk_run(runs, "F-2", "timed_out")
    html = build_dashboard(runs)
    assert "F-2" in html and "timed_out" in html
    assert "A-1" in html


def test_dashboard_applies_the_failure_status_class(tmp_path):
    """The `.s-timed_out/.s-failed/.s-cancelled` CSS rules only fire if the status cell carries the class."""
    runs = tmp_path / "runs"
    _mk_run(runs, "A-1", "completed")
    _mk_run(runs, "F-2", "timed_out")
    _mk_run(runs, "F-3", "failed")
    html = build_dashboard(runs)
    body = html.split("<tbody>", 1)[1]
    assert '<td class="s-timed_out">timed_out</td>' in body
    assert '<td class="s-failed">failed</td>' in body
    assert '<td class="s-completed">completed</td>' in body


def test_dashboard_status_class_cannot_break_out_of_the_attribute(tmp_path):
    runs = tmp_path / "runs"
    _mk_run(runs, "A-1", 'completed" onmouseover="x')
    html = build_dashboard(runs)
    assert 'onmouseover="x"' not in html
    assert '<td class="s-completed&quot; onmouseover=&quot;x">completed&quot; onmouseover=&quot;x</td>' in html


def test_dashboard_escapes_html(tmp_path):
    runs = tmp_path / "runs"
    _mk_run(runs, "A-1", "completed")
    # inject an html-ish run_id via manifest
    (runs / "A-1" / "manifest.json").write_text(json.dumps({
        "run_id": "<script>x</script>", "track": "A", "profile": "p", "status": "completed", "outcome": "o"}))
    html = build_dashboard(runs)
    assert "<script>x</script>" not in html
    assert "&lt;script&gt;" in html


def _manifest(**extra) -> dict:
    return {"run_id": "x", "track": "D", "profile": "D_missing_validation", "status": "completed", "outcome": "recovered",
            "sample_count": 1, "created_at": "2026-12-08T00:00:00+00:00", **extra}


def test_bundle_reads_the_manifest_shapes_the_pipeline_really_writes(tmp_path):
    """Shapes copied from real `make cycle` output: (1) a raw run by the generic runner has an evaluator
    outcome but no attack_succeeded; (2) a per-side manifest says it and lists controls.disabled;
    (3) a cycle manifest carries a verdict only. The DApp used to read `controls.disabled_control`,
    a key that never existed, so the "control đã tắt" column was always empty."""
    import json

    from lab.reporting.dashboard import write_lab_bundle

    runs = tmp_path / "runs"
    dirs = {
        "D-raw-vuln": (runs / "D-raw-vuln", dict(run_id="D-raw-vuln")),                                   # recovered
        "D-raw-fix": (runs / "D-raw-fix", dict(run_id="D-raw-fix", profile="fixed", outcome="not_recovered")),
        "side": (runs / "track-d" / "t1", dict(run_id="D-side", profile="D_missing_validation", outcome="recovered",
                                               attack_succeeded=True, controls={"disabled": ["SEC-C01"]})),
        "cycle": (runs / "cycles" / "D-t2", dict(run_id="D-cycle", profile="cycle", outcome="fixed_verified",
                                                 attack_succeeded=None, controls=None)),
        "failed": (runs / "F-t3", dict(run_id="F-failed", track="F", status="failed", outcome="failed")),
        "inconclusive": (runs / "E-t4", dict(run_id="E-inc", track="E", outcome="inconclusive")),
    }
    for _, (d, m) in dirs.items():
        d.mkdir(parents=True)
        (d / "manifest.json").write_text(json.dumps(_manifest(**m)))
    out = write_lab_bundle(runs, tmp_path / "bundle")
    rows = {r["run_id"]: r for r in json.loads(out.read_text())["runs"]}

    assert rows["D-raw-vuln"]["attack_succeeded"] is True, "evaluator outcome 'recovered' = the attack got through"
    assert rows["D-raw-fix"]["attack_succeeded"] is False
    assert rows["D-side"]["attack_succeeded"] is True
    assert rows["D-side"]["disabled_control"] == "SEC-C01"
    assert rows["D-cycle"]["attack_succeeded"] is None and rows["D-cycle"]["outcome"] == "fixed_verified"
    assert rows["D-cycle"]["disabled_control"] is None
    assert rows["F-failed"]["attack_succeeded"] is None, "a failed run decides nothing"
    assert rows["E-inc"]["attack_succeeded"] is None, "inconclusive is not a guess"
    assert set(rows) == {"D-raw-vuln", "D-raw-fix", "D-side", "D-cycle", "F-failed", "E-inc"}


def test_scan_runs_skips_empty_leftover_dirs(tmp_path):
    from lab.reporting.portfolio import scan_runs

    (tmp_path / "cycles" / "20260101T000000Z").mkdir(parents=True)  # no manifest
    (tmp_path / "cycles" / "D-20260101T000001Z").mkdir(parents=True)
    (tmp_path / "cycles" / "D-20260101T000001Z" / "manifest.json").write_text(json.dumps(_manifest()))
    assert [r["run_id"] for r in scan_runs(tmp_path)] == ["x"]


# --------------------------------------------------------------------------------------------
# Bảng tóm tắt, lọc, sắp xếp, chi tiết, thư viện hình — mọi thứ sinh ra từ dữ liệu, không gõ tay.
# --------------------------------------------------------------------------------------------

def _mk_manifest(runs: Path, name: str, **fields) -> Path:
    """Một run có manifest đầy đủ (khác `_mk_run`: nhận thêm mọi trường được phép)."""
    d = runs / name
    d.mkdir(parents=True)
    m = {"run_id": name, "track": "D", "profile": "standard", "status": "completed", "outcome": "recovered"}
    m.update(fields)
    (d / "manifest.json").write_text(json.dumps(m))
    return d


def _total(html: str) -> int:
    return int(re.search(r'data-stat="total">(\d+)<', html).group(1))


def _stats(html: str) -> dict[str, tuple[int, str, str]]:
    """data-stat -> (số đếm, tên, phần trăm), theo đúng thứ tự chúng xuất hiện trên trang."""
    row = re.compile(r'<li data-stat="([^"]*)"[^>]*>.*?<span class="num">(\d+)</span>'
                     r'<span class="name">(.*?)</span><span class="pct">([^<]*)</span>', re.S)
    return {k: (int(n), name, pct) for k, n, name, pct in row.findall(html)}


def test_dashboard_summary_counts_are_computed_from_the_runs(tmp_path):
    """Thẻ tóm tắt đếm đúng theo status / track / kết quả tấn công, kể cả loại bằng 0."""
    runs = tmp_path / "runs"
    _mk_manifest(runs, "D-1", track="D", profile="D_missing_validation", attack_succeeded=True)
    _mk_manifest(runs, "D-2", track="D", profile="fixed", outcome="not_recovered", attack_succeeded=False)
    _mk_manifest(runs, "F-1", track="F", profile="F_vulnerable_build", status="timed_out", outcome="inconclusive")
    _mk_manifest(runs, "G-1", track="G", profile="cycle", status="failed", outcome="failed", attack_succeeded=None)
    html = build_dashboard(runs)

    assert _total(html) == 4
    assert "Hiện 4 / 4 run" in html
    got = _stats(html)
    assert got == {
        "status:completed": (2, "completed", "50%"),
        "status:failed": (1, "failed", "25%"),
        "status:timed_out": (1, "timed_out", "25%"),
        "status:cancelled": (0, "cancelled", "0%"),  # nêu cả khi không có run nào
        "track:D": (2, "D", "50%"),
        "track:F": (1, "F", "25%"),
        "track:G": (1, "G", "25%"),
        "attack:yes": (1, "Tấn công thành công", "25%"),
        "attack:no": (1, "Bị chặn", "25%"),
        "attack:unknown": (2, "Chưa quyết định", "50%"),  # run hỏng không kết luận gì
    }
    # bốn trạng thái quen thuộc luôn đứng trước, theo đúng thứ tự đó
    assert [k for k in got if k.startswith("status:")] == [
        "status:completed", "status:failed", "status:timed_out", "status:cancelled"]


def test_dashboard_numbers_follow_the_data_not_a_literal(tmp_path):
    """Cùng một bộ sinh, hai tập run khác nhau thì mọi con số trên trang khác theo."""
    one, five = tmp_path / "one" / "runs", tmp_path / "five" / "runs"
    _mk_manifest(one, "A-1")
    for i in range(5):
        _mk_manifest(five, f"A-{i}", status="completed" if i == 0 else "failed")
    h1, h5 = build_dashboard(one), build_dashboard(five)

    assert _total(h1) == 1 and _total(h5) == 5
    assert "<strong>1</strong>" in h1 and "<strong>5</strong>" in h5
    assert "width:100.0%" in h1 and "width:20.0%" in h5  # thanh tỉ lệ cũng suy ra từ dữ liệu


def test_dashboard_renders_without_any_run(tmp_path):
    """Không run nào (máy sạch, chưa trích xuất index) thì trang vẫn dựng được — không chia cho 0."""
    html = build_dashboard(tmp_path / "runs")
    assert _total(html) == 0
    assert "Chưa có run nào." in html
    assert '<td class="s-' not in html


def test_dashboard_browser_filters_are_data_driven(tmp_path):
    """Ô tìm kiếm + ba hộp chọn; lựa chọn lấy từ chính dữ liệu run, không gõ sẵn danh sách."""
    runs = tmp_path / "runs"
    _mk_manifest(runs, "A-1", track="A", profile="standard", status="completed")
    _mk_manifest(runs, "B-1", track="B", profile="fixed", status="failed")
    html = build_dashboard(runs)

    assert '<input type="search" id="q"' in html
    for sel in ("f-track", "f-profile", "f-status"):
        assert f'<select id="{sel}">' in html
    assert '<option value="">Tất cả</option>' in html
    assert '<option value="A">A</option>' in html and '<option value="B">B</option>' in html
    assert '<option value="completed">completed</option>' in html
    assert '<option value="C">' not in html, "không có track C trong dữ liệu thì không được có lựa chọn C"
    assert '<option value="timed_out">' not in html, "hộp lọc chỉ mời trạng thái thật sự có run"
    # progressive enhancement: thanh lọc chỉ hiện khi script đã chạy (không có nút chết khi tắt JS)
    assert 'class="toolbar js-only"' in html and 'class="ghost">Đặt lại</button>' in html


def test_dashboard_shows_every_row_when_javascript_is_off(tmp_path):
    """Tắt JS thì mọi dòng vẫn hiện: không dòng nào bị ẩn sẵn trong markup hay bằng style nội tuyến."""
    runs = tmp_path / "runs"
    for i, status in enumerate(("completed", "failed", "timed_out", "cancelled")):
        _mk_manifest(runs, f"R-{i}", status=status)
    html = build_dashboard(runs)

    run_rows = re.findall(r'<tr class="run"[^>]*>', html)
    assert len(run_rows) == 4
    assert "hidden" not in "".join(run_rows), "không dòng run nào được mang thuộc tính hidden"
    assert 'style="display:none' not in html
    for status in ("completed", "failed", "timed_out", "cancelled"):
        assert f'<td class="s-{status}">{status}</td>' in html
    # chỉ có script mới ẩn dòng, qua đúng một quy tắc
    assert "[hidden]{display:none !important}" in html
    assert "<noscript>" in html


def test_dashboard_sorts_from_the_header(tmp_path):
    """Mỗi cột sắp xếp được mang aria-sort + một nút trong <thead>; cột bằng chứng thì không."""
    runs = tmp_path / "runs"
    _mk_manifest(runs, "A-1")
    html = build_dashboard(runs)
    head = html.split("<thead>", 1)[1].split("</thead>", 1)[0]

    assert head.count('aria-sort="none"') == 6
    assert head.count("<button") == 6
    assert '<button type="button" class="sort js-only" data-col="0">Mã run' in head
    assert '<th scope="col">Bằng chứng</th>' in head, "cột bằng chứng chỉ có nhãn"
    # nút sắp xếp là js-only, nhãn văn bản mới là thứ người không có JS đọc được
    assert head.count('class="sort-label"') == 6


def test_dashboard_expands_the_allowed_fields_of_each_run(tmp_path):
    """Mỗi run có <details> riêng, hiện đúng những trường được phép."""
    runs = tmp_path / "runs"
    _mk_manifest(runs, "A-1", sample_count=7, source_type="synthetic", curve="toy32", build="lab-python",
                 created_at="2026-12-08T00:00:00+00:00", controls={"disabled": ["SEC-C01"]})
    _mk_manifest(runs, "F-1", status="failed", outcome="failed")  # run hỏng: không có curve/build
    html = build_dashboard(runs)

    assert html.count("<details>") == 2
    for key in ("created_at", "sample_count", "source_type", "curve", "build", "disabled_control"):
        assert f'<span class="key">{key}</span>' in html
    assert "<dd>7</dd>" in html and "<dd>toy32</dd>" in html and "<dd>SEC-C01</dd>" in html
    assert "<dd>—</dd>" in html, "trường vắng mặt hiện dấu gạch ngang, không phải chuỗi rỗng"


def test_dashboard_escapes_every_run_supplied_field(tmp_path):
    """Payload độc nằm trong MỌI trường được phép (kể cả tên thư mục run) không bao giờ thành markup."""
    payload = '<img src=x onerror="alert(1)">" onmouseover="boom'
    runs = tmp_path / "runs"
    d = runs / payload  # tên thư mục cũng là dữ liệu do run cung cấp (_rel_dir)
    d.mkdir(parents=True)
    (d / "manifest.json").write_text(json.dumps({
        "run_id": payload, "track": payload, "profile": payload, "status": payload, "outcome": payload,
        "sample_count": payload, "source_type": payload, "curve": payload, "build": payload,
        "created_at": payload, "controls": {"disabled": [payload]}}))
    html = build_dashboard(runs)

    assert payload not in html
    assert "<img src=x" not in html
    assert 'onmouseover="boom' not in html
    assert escape(payload) in html
    assert html.count(escape(payload)) >= 10, "payload phải tới được ô, thuộc tính lọc, lựa chọn và phần chi tiết"
    assert "&lt;img src=x onerror=&quot;alert(1)&quot;&gt;" in html


def test_dashboard_never_links_outside_the_evidence_tree(tmp_path):
    """Bản chỉ mục đã commit là dữ liệu: một `_rel_dir` trỏ ra ngoài cây thì không được thành liên kết."""
    idx = tmp_path / "evidence" / "run-index.json"
    (idx.parent / "D-1").mkdir(parents=True)  # run này ĐÃ được xuất bằng chứng
    idx.write_text(json.dumps({"runs": [
        {"run_id": "evil", "track": "D", "profile": "p", "status": "completed", "outcome": "o",
         "attack_succeeded": True, "_rel_dir": "../../etc"},
        {"run_id": "ok", "track": "D", "profile": "p", "status": "completed", "outcome": "o",
         "attack_succeeded": False, "_rel_dir": "D-1"}]}))
    html = build_dashboard(tmp_path / "runs")  # không có runs/ → đọc bản chỉ mục đã commit

    assert "../../etc" not in html
    assert "evil" in html, "run vẫn phải hiện, chỉ là không có liên kết"
    assert 'href="../../evidence/D-1/"' in html
    assert "evidence/run-index.json" in html  # trang nói rõ nó đọc từ đâu


def test_dashboard_marks_runs_whose_evidence_bundle_is_missing(tmp_path):
    """Bản chỉ mục đã commit liệt kê cả run chưa được xuất bằng chứng: ô đó phải nói vậy, không phát liên kết 404."""
    idx = tmp_path / "evidence" / "run-index.json"
    (idx.parent / "published").mkdir(parents=True)
    idx.write_text(json.dumps({"runs": [
        {"run_id": "published-run", "track": "D", "profile": "p", "status": "completed", "outcome": "o",
         "attack_succeeded": True, "_rel_dir": "published"},
        {"run_id": "index-only-run", "track": "D", "profile": "p", "status": "completed", "outcome": "o",
         "attack_succeeded": False, "_rel_dir": "not-extracted"}]}))
    html = build_dashboard(tmp_path / "runs")  # không có runs/ → đọc bản chỉ mục đã commit

    assert 'href="../../evidence/published/"' in html
    assert "not-extracted" not in html, "không liên kết nào được trỏ tới thư mục không tồn tại"
    assert "index-only-run" in html, "run vẫn phải hiện, chỉ là không có liên kết"
    assert html.count("chưa xuất bằng chứng") == 1


def test_dashboard_links_live_runs_that_exist_on_disk(tmp_path):
    """Nguồn `runs/`: mọi run được quét từ đĩa thì thư mục của nó có thật, nên ô bằng chứng luôn là liên kết."""
    runs = tmp_path / "runs"
    _mk_manifest(runs, "A-1")
    _mk_manifest(runs, "track-d/t1")
    html = build_dashboard(runs)

    assert 'href="../../runs/A-1/"' in html and 'href="../../runs/track-d/t1/"' in html
    assert "chưa xuất bằng chứng" not in html


def test_dashboard_gallery_is_lazy_and_captioned(tmp_path):
    """Hình tải trễ, có chú thích tiếng Việt, và giữ chỗ đúng kích thước khi tệp PNG đọc được."""
    fig = tmp_path / "figures"
    fig.mkdir()
    png = b"\x89PNG\r\n\x1a\n" + struct.pack(">I", 13) + b"IHDR" + struct.pack(">II", 3, 2) + b"\x00" * 13
    (fig / "cve-status.png").write_bytes(png)
    (fig / "zz-unknown.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"0" * 600)  # không đọc được IHDR
    html = build_dashboard(tmp_path / "runs", fig)

    assert 'src="figures/cve-status.png"' in html
    assert html.count('loading="lazy"') == 2 and html.count("<figcaption>") == 2
    assert "Trạng thái các CVE trong dossier D7" in html  # chú thích tiếng Việt cho hình đã biết
    assert "zz-unknown.png" in html  # hình lạ vẫn hiện, chú thích là tên tệp
    assert 'width="3" height="2"' in html


def test_dashboard_has_dark_mode_and_a_print_stylesheet(tmp_path):
    runs = tmp_path / "runs"
    _mk_manifest(runs, "A-1")
    css = build_dashboard(runs).split("<style>", 1)[1].split("</style>", 1)[0]

    assert "@media (prefers-color-scheme:dark)" in css
    assert 'html[data-theme="dark"]' in css  # nút đổi giao diện ghi đè được prefers-color-scheme
    assert "@media print" in css and "table-header-group" in css


def test_dashboard_stays_read_only(tmp_path):
    """Không biểu mẫu, không nút chạy run, không gọi mạng, không tài nguyên ngoài trang."""
    runs = tmp_path / "runs"
    _mk_manifest(runs, "A-1")
    html = build_dashboard(runs)

    assert "<form" not in html
    for token in ("fetch(", "XMLHttpRequest", "WebSocket", "sendBeacon", "http://", "https://", "<iframe"):
        assert token not in html
    buttons = re.findall(r"<button[^>]*>", html)
    assert len(buttons) == 8  # 6 nút sắp xếp + Đặt lại + đổi giao diện — không gì hơn
    assert all('class="sort js-only"' in b or 'id="reset"' in b or 'id="theme"' in b for b in buttons)


def test_dashboard_chrome_is_vietnamese(tmp_path):
    runs = tmp_path / "runs"
    _mk_manifest(runs, "A-1")
    html = build_dashboard(runs)

    assert '<html lang="vi">' in html
    for label in ("Mã run", "Trạng thái", "Kết quả", "Tấn công thành công?", "Bằng chứng", "Chi tiết kỹ thuật"):
        assert label in html
    for old in ("<th>run_id</th>", "<th>status</th>", "<th>evidence</th>", "Runs (read-only)"):
        assert old not in html, "giao diện không được trộn nhãn tiếng Anh cũ"


def test_write_dashboard_never_rewrites_the_committed_report_figures(tmp_path):
    """`make dashboard` is a read-only view: it writes the dashboard copy of the charts and must not touch
    docs/report/figures (14 tracked PNGs).

    It used to write both copies, so the target silently rewrote committed binaries, left the tree dirty, and
    guard-mutation / reference-probes then refused to run. The committed figures are refreshed on purpose by
    `make doc-figures` and by `lab.reporting.portfolio.write_report`.
    """
    import shutil

    from lab.common.environment import REPO_ROOT
    from lab.reporting.dashboard import write_dashboard

    shutil.copytree(REPO_ROOT / "data" / "public-corpus", tmp_path / "data" / "public-corpus")
    runs = tmp_path / "runs"
    _mk_run(runs, "A-1", "completed")
    doc_figs = tmp_path / "docs" / "report" / "figures"
    doc_figs.mkdir(parents=True)
    (doc_figs / "cve-status.png").write_bytes(b"sentinel")

    out = write_dashboard(runs, tmp_path / "runtime" / "dashboard" / "index.html")

    assert out.exists()
    assert [p.name for p in doc_figs.iterdir()] == ["cve-status.png"]  # nothing added, nothing rewritten
    assert (doc_figs / "cve-status.png").read_bytes() == b"sentinel"
    assert list((tmp_path / "runtime" / "dashboard" / "figures").glob("*.png"))  # the dashboard copy IS written
