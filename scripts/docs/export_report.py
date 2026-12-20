#!/usr/bin/env python3
"""Xuất docs/report/report.md ra Word (.docx) và PDF (.pdf) — bản gộp để nộp, ảnh nhúng, bảng rộng ở trang
ngang — rồi **đo số trang thật** của PDF. Markdown vẫn là nguồn sự thật; script này chỉ render.

Bộ đọc Markdown ở đây là bản mở rộng của scripts/docs/export_security_doc.py. Tệp cũ **không bị sửa**: script
này import lại Run / Block / WIDE_TABLE_COLUMNS / find_fonts từ đó, còn phần đọc Markdown và hai bộ render
được viết lại ở đây vì phải xử lý thêm các cấu trúc mà bộ đọc cũ chưa làm được:

  * tiêu đề cấp 4 (`####`) — bộ đọc cũ chỉ nhận `#`/`##`/`###`, cấp 4 rơi vào nhánh "đoạn văn" và in ra
    nguyên văn cả bốn dấu `#`;
  * ô bảng chứa `|` đã escape (`\\|`) — bộ đọc cũ tách mọi `|` nên một ô như vậy làm lệch số cột và dừng hẳn;
  * khối mã ``` — bộ đọc cũ bỏ qua; ở đây render nguyên văn bằng font đơn cách;
  * chú thích HTML `<!-- ... -->` nằm giữa đoạn văn — bộ đọc cũ chỉ bỏ được chú thích đứng riêng một dòng;
    ở đây bỏ chú thích nhưng **giữ nguyên** chú thích nằm trong inline code (bảng phụ lục liệt kê marker);
  * bảng bị ngắt bởi một dòng trống ngay sau dòng phân cách — bộ đọc cũ tách thành hai bảng;
  * vùng in đậm **có chứa** inline code (ví dụ **Cột `cpu_cycles` đã đo được.**) — regex đơn của bộ đọc cũ
    nuốt cặp backtick vào chữ đậm nên mất định dạng code; ở đây đệ quy nên code bên trong vẫn là code.

Tooling (document export only — deliberately NOT a lab dependency):
    uv pip install --python /tmp/ecclab-venv/bin/python python-docx reportlab pypdf
Run (DejaVu fonts come from matplotlib when it is installed, otherwise pass --font-dir):
    /tmp/ecclab-venv/bin/python scripts/docs/export_report.py
    → <thư mục tạm của hệ thống>/ecclab-report-export/report.docx và report.pdf (sinh khi cần; không commit)
"""
from __future__ import annotations

import argparse
import html
import re
import shutil
import sys
import tempfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

# Tái sử dụng từ bộ xuất đã có (tệp cũ không bị sửa).
from export_security_doc import WIDE_TABLE_COLUMNS, Block, Run, find_fonts  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_INPUT = Path("docs/report/report.md")
# Machine-independent: the system temp dir, not a path that only exists on the machine of the wave that
# wrote this script (a hardcoded review-session path is not reproducible on a fresh clone).
DEFAULT_OUTDIR = Path(tempfile.gettempdir()) / "ecclab-report-export"

HEADING = re.compile(r"^(#{1,6})[ \t]+(.*)$")
IMAGE = re.compile(r"^!\[(.*?)\]\((.*?)\)[ \t]*$")
BULLET = re.compile(r"^[ \t]*[-*+][ \t]+")
NUMBER = re.compile(r"^[ \t]*\d+[.)][ \t]+")
HR = re.compile(r"^(-{3,}|\*{3,}|_{3,})$")
COMMENT = re.compile(r"<!--.*?-->")
CODE_SPAN = re.compile(r"(?P<ticks>`+)(?P<body>.+?)(?P=ticks)")
BLOCK_START = re.compile(r"^(#{1,6}[ \t]|```|<details|<!--|\||!\[|>)")


# ----------------------------------------------------------------------------- markdown reader
def inline(text: str) -> list[Run]:
    """Tách một chuỗi Markdown thành các run.

    Quét trái sang phải: gặp backtick thì lấy nguyên inline code (mọi ký tự bên trong, kể cả `*`, `**` và
    `<!-- -->`, được giữ nguyên); gặp chú thích HTML thì bỏ; gặp `**` hay `*` thì tìm dấu đóng — bỏ qua mọi
    inline code và chú thích nằm giữa — rồi đệ quy vào phần thân. Nhờ vậy một vùng in đậm **có chứa** inline
    code vẫn giữ được định dạng code bên trong; regex đơn của bộ đọc cũ nuốt luôn cặp backtick vào chữ đậm.
    """
    return _tokenize(text.replace("<br>", " · "), bold=False, italic=False)  # <br> trong ô bảng → dấu phân cách


def _find_close(text: str, i: int, delim: str) -> int:
    """Vị trí dấu đóng của một vùng nhấn mạnh, bỏ qua inline code và chú thích HTML nằm giữa; -1 nếu không có."""
    n = len(text)
    while i < n:
        if text[i] == "`":
            m = CODE_SPAN.match(text, i)
            if m:
                i = m.end()
                continue
        elif text.startswith("<!--", i):
            m = COMMENT.match(text, i)
            if m:
                i = m.end()
                continue
        if text.startswith(delim, i):
            if delim == "*" and (text.startswith("**", i) or (i > 0 and text[i - 1] == "*")):
                return -1  # `**` nằm giữa một vùng nghiêng: coi như vùng nghiêng không đóng được
            return i
        i += 1
    return -1


def _tokenize(text: str, bold: bool, italic: bool) -> list[Run]:
    out: list[Run] = []
    buf: list[str] = []
    i, n = 0, len(text)

    def flush() -> None:
        if buf:
            out.append(Run("".join(buf), bold=bold, italic=italic))
            buf.clear()

    while i < n:
        ch = text[i]
        if ch == "`":
            m = CODE_SPAN.match(text, i)
            if m:
                flush()
                out.append(Run(m.group("body"), bold=bold, italic=italic, code=True))
                i = m.end()
                continue
        elif text.startswith("<!--", i):
            m = COMMENT.match(text, i)
            if m:
                flush()
                i = m.end()
                continue
        if text.startswith("**", i):
            close = _find_close(text, i + 2, "**")
            if close != -1:
                flush()
                out.extend(_tokenize(text[i + 2:close], True, italic))
                i = close + 2
                continue
            buf.append("**")
            i += 2
            continue
        if ch == "*":
            close = _find_close(text, i + 1, "*")
            body = text[i + 1:close] if close != -1 else ""
            if body and not body[0].isspace() and not body[-1].isspace():
                flush()
                out.extend(_tokenize(body, bold, True))
                i = close + 1
                continue
            buf.append("*")
            i += 1
            continue
        buf.append(ch)
        i += 1
    flush()
    return [r for r in out if r.text]


def split_row(line: str) -> list[str]:
    """Tách một dòng bảng ống thành các ô, chỉ tách ở `|` chưa escape và trả lại `\\|` thành `|`."""
    s = line.strip()
    if s.startswith("|"):
        s = s[1:]
    if s.endswith("|") and not s.endswith("\\|"):
        s = s[:-1]
    return [c.strip().replace("\\|", "|") for c in re.split(r"(?<!\\)\|", s)]


def is_sep(cells: list[str]) -> bool:
    return bool(cells) and all(re.fullmatch(r":?-{3,}:?", c) for c in cells)


def _collect_table(lines: list[str], i: int, n: int) -> tuple[list[list[str]], int | None, int]:
    """Đọc một khối bảng; trả về (các dòng dữ liệu, chỉ số dòng phân cách, vị trí dòng kế tiếp)."""
    rows: list[list[str]] = []
    sep_at: int | None = None
    while i < n and lines[i].startswith("|"):
        cells = split_row(lines[i])
        if is_sep(cells):
            if sep_at is None:
                sep_at = len(rows)
        else:
            rows.append(cells)
        i += 1
    return rows, sep_at, i


def parse(md: str, base_dir: Path) -> tuple[list[Block], Counter, list[str]]:
    """Đọc Markdown thành các khối; trả về (khối, số đếm theo loại, các ghi chú về cấu trúc đã xử lý thêm)."""
    lines = md.splitlines()
    blocks: list[Block] = []
    stats: Counter = Counter()
    notes: list[str] = []
    i, n = 0, len(lines)
    in_details = False
    while i < n:
        line = lines[i]
        stripped = line.strip()
        if stripped.startswith("<details"):
            in_details = True
            stats["details"] += 1
            i += 1
            continue
        if stripped == "</details>":
            in_details = False
            i += 1
            continue
        if in_details:
            i += 1
            continue
        if stripped.startswith("```"):
            lang = stripped[3:].strip()
            start = i
            i += 1
            body: list[str] = []
            while i < n and not lines[i].strip().startswith("```"):
                body.append(lines[i])
                i += 1
            i += 1
            blocks.append(Block("code", text="\n".join(body)))
            stats["code"] += 1
            notes.append(f"khối mã ở dòng {start + 1} ({lang or 'không nhãn'}, {len(body)} dòng) được render nguyên văn")
            continue
        if not stripped or HR.match(stripped) or (stripped.startswith("<!--") and stripped.endswith("-->")):
            i += 1
            continue
        m = HEADING.match(line)
        if m:
            level = len(m.group(1))
            text = m.group(2).strip()
            kind = {1: "title", 2: "h1", 3: "h2", 4: "h3"}.get(level)
            if kind is None:
                kind = "h3"
                notes.append(f"tiêu đề cấp {level} ở dòng {i + 1} được render như tiêu đề cấp 4")
            blocks.append(Block(kind, text, inline(text)))
            stats[f"h{level}"] += 1
            i += 1
            continue
        m = IMAGE.match(stripped)
        if m:
            path = base_dir / m.group(2)
            if not path.is_file():
                raise SystemExit(f"ảnh không tồn tại: {m.group(2)} (dòng {i + 1})")
            image = Block("image", m.group(1), path=path)
            i += 1
            while i < n and not lines[i].strip():
                i += 1
            if i < n:
                cap = lines[i].strip()
                if cap.startswith("*") and cap.endswith("*") and len(cap) > 2 and not BULLET.match(cap):
                    image.runs = inline(cap)
                    i += 1
            blocks.append(image)
            stats["image"] += 1
            continue
        if line.startswith("|"):
            start = i
            rows, sep_at, i = _collect_table(lines, i, n)
            if sep_at is not None and len(rows) == sep_at:
                # Chỉ có hàng tiêu đề + dòng phân cách: dữ liệu có thể nằm sau một dòng trống.
                j = i
                while j < n and not lines[j].strip():
                    j += 1
                if j < n and lines[j].startswith("|"):
                    more, more_sep, j2 = _collect_table(lines, j, n)
                    if more_sep is None and more and len(more[0]) == len(rows[0]):
                        notes.append(
                            f"bảng ở dòng {start + 1} bị ngắt bởi một dòng trống sau dòng phân cách: "
                            f"đã gộp {len(more)} dòng dữ liệu vào cùng bảng")
                        stats["table_merged"] += 1
                        rows = rows + more
                        i = j2
            if sep_at is None:
                notes.append(f"bảng ở dòng {start + 1} không có dòng phân cách: hàng đầu vẫn được in đậm như tiêu đề")
            widths = sorted({len(r) for r in rows})
            if len(widths) > 1:
                width = widths[-1]
                for r in rows:
                    r.extend([""] * (width - len(r)))
                notes.append(f"bảng ở dòng {start + 1} có dòng lệch số cột {widths}: đã đệm cho đủ {width} cột")
                stats["table_ragged"] += 1
            blocks.append(Block("table", rows=rows))
            stats["table"] += 1
            continue
        if line.startswith(">"):
            parts: list[str] = []
            while i < n and lines[i].startswith(">"):
                parts.append(lines[i][1:].strip())
                i += 1
            text = " ".join(p for p in parts if p)
            blocks.append(Block("quote", text, inline(text)))
            stats["quote"] += 1
            continue
        if BULLET.match(line) or NUMBER.match(line):
            kind = "bullets" if BULLET.match(line) else "numbers"
            items: list[list[Run]] = []
            while i < n and lines[i].strip():
                cur = lines[i]
                mark = BULLET.match(cur) or NUMBER.match(cur)
                if mark:
                    items.append(inline(cur[mark.end():].strip()))
                elif items and not BLOCK_START.match(cur.lstrip()) and not HR.match(cur.strip()):
                    items[-1].extend(inline(" " + cur.strip()))
                else:
                    break
                i += 1
            blocks.append(Block(kind, items=items))
            stats[kind] += 1
            continue
        parts = [stripped]
        i += 1
        while i < n and lines[i].strip():
            cur = lines[i]
            if BLOCK_START.match(cur.lstrip()) or BULLET.match(cur) or NUMBER.match(cur) or HR.match(cur.strip()):
                break
            parts.append(cur.strip())
            i += 1
        text = " ".join(parts)
        blocks.append(Block("para", text, inline(text)))
        stats["para"] += 1
    return blocks, stats, notes


def is_wide(block: Block, min_cols: int = WIDE_TABLE_COLUMNS) -> bool:
    return block.kind == "table" and len(block.rows[0]) >= min_cols


def wide_map(blocks: list[Block], min_cols: int = WIDE_TABLE_COLUMNS) -> list[bool]:
    """Một tiêu đề đi cùng trang ngang khi khối nội dung đầu tiên sau chuỗi tiêu đề là bảng rộng, để tiêu đề
    và bảng không bị tách đôi (bản mở rộng của hàm cũ: nhận thêm tiêu đề cấp 4 và ngưỡng cột truyền vào)."""
    flags = []
    for idx, block in enumerate(blocks):
        if block.kind in ("h1", "h2", "h3"):
            j = idx
            while j < len(blocks) and blocks[j].kind in ("h1", "h2", "h3"):
                j += 1
            flags.append(j < len(blocks) and is_wide(blocks[j], min_cols))
        else:
            flags.append(is_wide(block, min_cols))
    return flags


def _runs_of(block: Block) -> list[list[Run]]:
    if block.kind in ("title", "h1", "h2", "h3", "para", "quote", "image"):
        return [block.runs]
    if block.kind in ("bullets", "numbers"):
        return block.items
    if block.kind == "table":
        return [inline(cell) for row in block.rows for cell in row]
    return []


# ----------------------------------------------------------------------------- Word
def render_docx(blocks: list[Block], out: Path, title: str, subject: str,
                 wide_cols: int = WIDE_TABLE_COLUMNS) -> None:
    from docx import Document
    from docx.enum.section import WD_ORIENT, WD_SECTION
    from docx.enum.table import WD_TABLE_ALIGNMENT
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    from docx.shared import Cm, Pt, RGBColor

    doc = Document()
    doc.core_properties.title = title
    doc.core_properties.author = "4rtist3"
    doc.core_properties.subject = subject

    def page(section, landscape: bool) -> None:
        w, h = (29.7, 21.0) if landscape else (21.0, 29.7)
        section.orientation = WD_ORIENT.LANDSCAPE if landscape else WD_ORIENT.PORTRAIT
        section.page_width, section.page_height = Cm(w), Cm(h)
        m = 1.8 if landscape else 2.0
        section.left_margin = section.right_margin = Cm(m)
        section.top_margin = section.bottom_margin = Cm(1.8)

    page(doc.sections[0], landscape=False)
    normal = doc.styles["Normal"]
    normal.font.name = "Calibri"
    normal.font.size = Pt(10.5)
    normal.paragraph_format.space_after = Pt(4)
    normal.paragraph_format.line_spacing = 1.1
    for name, size in (("Heading 1", 16), ("Heading 2", 13), ("Heading 3", 11.5), ("Title", 22)):
        st = doc.styles[name]
        st.font.name = "Calibri"
        st.font.size = Pt(size)
        st.font.color.rgb = RGBColor(0x1F, 0x3A, 0x5F)
        st.paragraph_format.space_before = Pt(12)
        st.paragraph_format.space_after = Pt(6)

    current = "portrait"

    def ensure(landscape: bool) -> None:
        nonlocal current
        want = "landscape" if landscape else "portrait"
        if want != current:
            page(doc.add_section(WD_SECTION.NEW_PAGE), landscape)
            current = want

    def add_runs(paragraph, runs: list[Run], size: float | None = None, force_bold: bool = False) -> None:
        for r in runs:
            run = paragraph.add_run(r.text)
            run.bold = r.bold or force_bold
            run.italic = r.italic
            if r.code:
                run.font.name = "Consolas"
                run.font.size = Pt((size or 10.5) - 0.5)
            elif size:
                run.font.size = Pt(size)

    def add_table(block: Block) -> None:
        cols = len(block.rows[0])
        table = doc.add_table(rows=len(block.rows), cols=cols)
        table.alignment = WD_TABLE_ALIGNMENT.CENTER
        table.autofit = True
        try:
            table.style = "Light Grid Accent 1"
        except KeyError:
            table.style = "Table Grid"
        for r, row in enumerate(block.rows):
            for c, text in enumerate(row):
                cell = table.cell(r, c)
                p = cell.paragraphs[0]
                p.paragraph_format.space_after = Pt(0)
                add_runs(p, inline(text), size=9, force_bold=(r == 0))
        tr_pr = table.rows[0]._tr.get_or_add_trPr()
        header = OxmlElement("w:tblHeader")
        header.set(qn("w:val"), "true")
        tr_pr.append(header)
        doc.add_paragraph().paragraph_format.space_after = Pt(2)

    def add_image(block: Block) -> None:
        from PIL import Image as PILImage

        section = doc.sections[-1]
        usable_w = section.page_width - section.left_margin - section.right_margin
        usable_h = section.page_height - section.top_margin - section.bottom_margin - Cm(2)
        with PILImage.open(block.path) as im:
            iw, ih = im.size
        width = usable_w
        if width * ih / iw > usable_h:  # ảnh cao hơn trang thì thu theo chiều cao
            width = int(usable_h * iw / ih)
        doc.add_picture(str(block.path), width=width)
        doc.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER
        if block.runs:
            cap = doc.add_paragraph()
            cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
            add_runs(cap, [Run(r.text, italic=True) for r in block.runs], size=9)
            for run in cap.runs:
                run.font.color.rgb = RGBColor(0x55, 0x55, 0x55)

    def add_code(block: Block) -> None:
        p = doc.add_paragraph()
        p.paragraph_format.left_indent = Cm(0.4)
        p.paragraph_format.space_after = Pt(6)
        lines = block.text.split("\n")
        for k, ln in enumerate(lines):
            run = p.add_run(ln)
            run.font.name = "Consolas"
            run.font.size = Pt(8.5)
            if k < len(lines) - 1:
                run.add_break()

    for block, is_wide_page in zip(blocks, wide_map(blocks, wide_cols)):
        ensure(is_wide_page)
        if block.kind == "title":
            p = doc.add_paragraph(style="Title")
            add_runs(p, block.runs)
        elif block.kind in ("h1", "h2", "h3"):
            p = doc.add_heading(level={"h1": 1, "h2": 2, "h3": 3}[block.kind])
            add_runs(p, block.runs)
        elif block.kind == "para":
            p = doc.add_paragraph()
            add_runs(p, block.runs)
        elif block.kind == "quote":
            p = doc.add_paragraph()
            p.paragraph_format.left_indent = Cm(0.6)
            add_runs(p, [Run(r.text, bold=r.bold, italic=True, code=r.code) for r in block.runs])
        elif block.kind == "image":
            add_image(block)
        elif block.kind == "code":
            add_code(block)
        elif block.kind == "table":
            add_table(block)
        elif block.kind in ("bullets", "numbers"):
            style = "List Bullet" if block.kind == "bullets" else "List Number"
            for item in block.items:
                p = doc.add_paragraph(style=style)
                add_runs(p, item)
        else:
            raise AssertionError(block.kind)
    out.unlink(missing_ok=True)
    doc.save(out)


# ----------------------------------------------------------------------------- PDF
def render_pdf(blocks: list[Block], out: Path, font_dir: Path, title: str, subject: str,
               body_pt: float = 9.8, margin_cm: float = 1.8,
               wide_cols: int = WIDE_TABLE_COLUMNS) -> tuple[int, list[str]]:
    """Dựng PDF; trả về (số trang bộ đếm nội bộ vừa vẽ, danh sách ký tự thiếu glyph trong font sẽ vẽ nó)."""
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import cm
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    from reportlab.platypus import (
        BaseDocTemplate,
        Frame,
        Image,
        KeepTogether,
        LongTable,
        NextPageTemplate,
        PageBreak,
        PageTemplate,
        Paragraph,
        Preformatted,
        Spacer,
        TableStyle,
    )

    pdfmetrics.registerFont(TTFont("DejaVu", str(font_dir / "DejaVuSans.ttf")))
    pdfmetrics.registerFont(TTFont("DejaVu-Bold", str(font_dir / "DejaVuSans-Bold.ttf")))
    pdfmetrics.registerFont(TTFont("DejaVu-Oblique", str(font_dir / "DejaVuSans-Oblique.ttf")))
    pdfmetrics.registerFont(TTFont("DejaVuMono", str(font_dir / "DejaVuSansMono.ttf")))
    pdfmetrics.registerFontFamily("DejaVu", normal="DejaVu", bold="DejaVu-Bold", italic="DejaVu-Oblique",
                                  boldItalic="DejaVu-Bold")

    def markup(runs: list[Run]) -> str:
        parts = []
        for r in runs:
            t = html.escape(r.text, quote=False)
            if r.code:
                parts.append(f'<font face="DejaVuMono" size="{body_pt - 1.3:.1f}">{t}</font>')
            elif r.bold:
                parts.append(f"<b>{t}</b>")
            elif r.italic:
                parts.append(f"<i>{t}</i>")
            else:
                parts.append(t)
        return "".join(parts)

    body = ParagraphStyle("body", fontName="DejaVu", fontSize=body_pt, leading=body_pt * 1.39, spaceAfter=4)
    cell = ParagraphStyle("cell", parent=body, fontSize=body_pt - 1.6, leading=(body_pt - 1.6) * 1.32, spaceAfter=0)
    head_cell = ParagraphStyle("head", parent=cell, fontName="DejaVu-Bold")
    title_st = ParagraphStyle("title", fontName="DejaVu-Bold", fontSize=body_pt + 9.2, leading=body_pt + 14.2,
                              spaceAfter=8, textColor=colors.HexColor("#1F3A5F"))
    h1 = ParagraphStyle("h1", fontName="DejaVu-Bold", fontSize=body_pt + 4.7, leading=body_pt + 8.2,
                        spaceBefore=12, spaceAfter=6, textColor=colors.HexColor("#1F3A5F"))
    h2 = ParagraphStyle("h2", fontName="DejaVu-Bold", fontSize=body_pt + 2.0, leading=body_pt + 5.2,
                        spaceBefore=9, spaceAfter=4, textColor=colors.HexColor("#1F3A5F"))
    h3 = ParagraphStyle("h3", fontName="DejaVu-Bold", fontSize=body_pt + 0.8, leading=body_pt + 3.8,
                        spaceBefore=7, spaceAfter=3, textColor=colors.HexColor("#1F3A5F"))
    quote = ParagraphStyle("quote", parent=body, fontName="DejaVu-Oblique",
                           textColor=colors.HexColor("#444444"), leftIndent=14)
    caption = ParagraphStyle("caption", parent=body, fontSize=body_pt - 1.3,
                             textColor=colors.HexColor("#555555"), alignment=1, spaceAfter=8)
    bullet = ParagraphStyle("bullet", parent=body, leftIndent=16, bulletIndent=4, spaceAfter=2)
    code_st = ParagraphStyle("code", parent=body, fontName="DejaVuMono", fontSize=body_pt - 1.8,
                             leading=(body_pt - 1.8) * 1.32, spaceAfter=6)

    margin = margin_cm * cm
    pages_drawn = 0

    class Doc(BaseDocTemplate):
        def __init__(self, fn: str):
            BaseDocTemplate.__init__(self, fn, title=title, author="4rtist3", subject=subject)
            pw, ph = A4
            lw, lh = landscape(A4)
            fp = Frame(margin, margin, pw - 2 * margin, ph - 2 * margin, id="fp", leftPadding=0, rightPadding=0,
                       topPadding=0, bottomPadding=0)
            fl = Frame(margin, margin, lw - 2 * margin, lh - 2 * margin, id="fl", leftPadding=0, rightPadding=0,
                       topPadding=0, bottomPadding=0)
            self.addPageTemplates([
                PageTemplate(id="portrait", frames=[fp], pagesize=A4, onPage=self.decorate(pw)),
                PageTemplate(id="landscape", frames=[fl], pagesize=landscape(A4), onPage=self.decorate(lw)),
            ])

        @staticmethod
        def decorate(width: float):
            def draw(canvas, doc):
                nonlocal pages_drawn
                pages_drawn += 1
                canvas.saveState()
                canvas.setFont("DejaVu", 7.5)
                canvas.setFillColor(colors.HexColor("#666666"))
                canvas.drawString(margin, 1.0 * cm, title[:110])
                canvas.drawRightString(width - margin, 1.0 * cm, f"trang {doc.page}")
                canvas.restoreState()
            return draw

    def col_widths(rows: list[list[str]], total: float, min_width: float = 1.6 * cm) -> list[float]:
        """Tỉ lệ theo ô dài nhất (có giảm chấn), rồi nâng mọi cột lên bề rộng tối thiểu đọc được và lấy phần
        dư từ các cột rộng theo tỉ lệ."""
        weights = [max(10, min(110, max(len(r[c]) for r in rows))) ** 0.8 for c in range(len(rows[0]))]
        s = sum(weights)
        widths = [total * w / s for w in weights]
        narrow = [w < min_width for w in widths]
        if any(narrow) and not all(narrow):
            deficit = sum(min_width - w for w, n in zip(widths, narrow) if n)
            wide_total = sum(w for w, n in zip(widths, narrow) if not n)
            widths = [min_width if n else w - deficit * w / wide_total for w, n in zip(widths, narrow)]
        return widths

    def add_table(block: Block, total: float) -> LongTable:
        data = [[Paragraph(markup(inline(t)), head_cell if r == 0 else cell) for t in row]
                for r, row in enumerate(block.rows)]
        t = LongTable(data, colWidths=col_widths(block.rows, total), repeatRows=1)
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#D9E2F3")),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#9AA5B1")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 4),
            ("RIGHTPADDING", (0, 0), (-1, -1), 4),
            ("TOPPADDING", (0, 0), (-1, -1), 3),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ]))
        return t

    doc = Doc(str(out))
    portrait_w, landscape_w = A4[0] - 2 * margin, landscape(A4)[0] - 2 * margin
    mono_char = pdfmetrics.stringWidth("0", "DejaVuMono", code_st.fontSize)
    story: list = []
    current = "portrait"
    for block, wide in zip(blocks, wide_map(blocks, wide_cols)):
        want = "landscape" if wide else "portrait"
        if want != current:
            if story:
                story += [NextPageTemplate(want), PageBreak()]
            current = want
        total = landscape_w if current == "landscape" else portrait_w
        if block.kind == "title":
            story.append(Paragraph(markup(block.runs), title_st))
        elif block.kind in ("h1", "h2", "h3"):
            story.append(Paragraph(markup(block.runs), {"h1": h1, "h2": h2, "h3": h3}[block.kind]))
        elif block.kind == "para":
            story.append(Paragraph(markup(block.runs), body))
        elif block.kind == "quote":
            story.append(Paragraph(markup(block.runs), quote))
        elif block.kind == "code":
            # Preformatted không phân tích markup nên giữ nguyên mọi ký tự và mọi khoảng trắng đầu dòng.
            story.append(Preformatted(block.text, code_st,
                                      maxLineLength=max(20, int(total / mono_char) - 2)))
        elif block.kind == "image":
            from PIL import Image as PILImage

            with PILImage.open(block.path) as im:
                w, h = im.size
            max_w = portrait_w
            max_h = A4[1] - 2 * margin - 3 * cm
            scale = min(max_w / w, max_h / h)
            cap_text = markup([Run(r.text, italic=True, code=r.code) for r in block.runs]) if block.runs \
                else f"<i>{html.escape(block.text, quote=False)}</i>"
            story.append(KeepTogether([Image(str(block.path), width=w * scale, height=h * scale),
                                       Paragraph(cap_text, caption)]))
            story.append(Spacer(1, 4))
        elif block.kind == "table":
            story.append(add_table(block, total))
            story.append(Spacer(1, 8))
        elif block.kind in ("bullets", "numbers"):
            for num, item in enumerate(block.items, 1):
                mark = "•" if block.kind == "bullets" else f"{num}."
                story.append(Paragraph(markup(item), bullet, bulletText=mark))
    out.unlink(missing_ok=True)
    doc.build(story)

    # Kiểm tra glyph: mọi ký tự sẽ được vẽ phải có glyph trong đúng font sẽ vẽ nó.
    faces = {name: pdfmetrics.getFont(name).face.charToGlyph
             for name in ("DejaVu", "DejaVu-Bold", "DejaVu-Oblique", "DejaVuMono")}
    missing: dict[tuple[str, str], int] = {}
    for block in blocks:
        in_quote = block.kind == "quote"
        groups = [("DejaVuMono", [Run(ch) for ch in block.text])] if block.kind == "code" else []
        for runs in _runs_of(block):
            for r in runs:
                if r.code:
                    face = "DejaVuMono"
                elif r.bold:
                    face = "DejaVu-Bold"
                elif in_quote or r.italic:
                    face = "DejaVu-Oblique"
                else:
                    face = "DejaVu"
                for ch in r.text:
                    if ch not in ("\n", "\r") and faces[face].get(ord(ch)) is None:
                        missing[(face, ch)] = missing.get((face, ch), 0) + 1
    return pages_drawn, [f"{face}:{ch!r}×{cnt}" for (face, ch), cnt in sorted(missing.items())]


# ----------------------------------------------------------------------------- đo đạc
def pdf_pages(path: Path) -> tuple[int, str]:
    """Đếm số trang của PDF đã sinh, bằng bộ đọc độc lập với reportlab."""
    try:
        from pypdf import PdfReader

        return len(PdfReader(str(path)).pages), "pypdf"
    except ImportError:
        data = path.read_bytes()
        return len(re.findall(rb"/Type\s*/Page[^s]", data)), "đếm /Type /Page trong tệp thô"


def pdf_images(path: Path) -> int:
    """Số XObject ảnh thật sự có trong PDF (đối chiếu với số khối ảnh đã đưa vào story)."""
    try:
        from pypdf import PdfReader
    except ImportError:
        return -1
    total = 0
    for page in PdfReader(str(path)).pages:
        resources = page.get("/Resources") or {}
        xobjects = resources.get("/XObject") or {}
        for name in xobjects:
            obj = xobjects[name].get_object()
            if obj.get("/Subtype") == "/Image":
                total += 1
    return total


def pdf_text(path: Path) -> str:
    try:
        from pypdf import PdfReader
    except ImportError:
        return ""
    return "\n".join((page.extract_text() or "") for page in PdfReader(str(path)).pages)


def _flat(text: str) -> str:
    return re.sub(r"\s+", " ", text)


def _tight(text: str) -> str:
    """Bỏ mọi khoảng trắng: reportlab ngắt dòng giữa một token dài (URL, số dài) nên so khớp sau khi bỏ
    khoảng trắng mới phân biệt được 'bị cắt cột' với 'được xuống dòng'."""
    return re.sub(r"\s+", "", text)


def _without_footer(text: str, title: str) -> str:
    """Bỏ chân trang (tiêu đề + 'trang N') khỏi văn bản trích xuất, vì nó nằm giữa hai nửa của một đoạn
    văn bị ngắt qua trang.

    Chỉ bỏ đúng dòng chân trang mà bộ dựng vẽ ở mỗi trang (`<tiêu đề> trang N`), hoặc một dòng chỉ chứa
    `trang N`. Bản trước bỏ **mọi** cụm `trang <số>` nên nuốt luôn những chỗ thân bài nói tới số trang (ví
    dụ `trang 225–242` của một tài liệu tham khảo) và báo một đoạn văn có mặt đầy đủ trong PDF là thiếu.
    """
    footer = rf"{re.escape(title[:110])}\s*trang\s+\d+"
    return re.sub(rf"(?m){footer}|^\s*trang\s+\d+\s*$", " ", text)


def _plain(runs: list[Run]) -> str:
    return "".join(r.text for r in runs)


def docx_report(path: Path) -> tuple[dict[str, int], str]:
    """Đọc lại chính tệp .docx vừa ghi: số bảng / ảnh / tiêu đề / đoạn và toàn bộ văn bản của nó."""
    from docx import Document

    doc = Document(str(path))
    parts = [p.text for p in doc.paragraphs]
    for table in doc.tables:
        for row in table.rows:
            for cell in row.cells:
                parts.append(cell.text)
    summary = {
        "đoạn": len(doc.paragraphs),
        "bảng": len(doc.tables),
        "ảnh": len(doc.inline_shapes),
        "tiêu đề": sum(1 for p in doc.paragraphs if p.style.name.startswith("Heading")),
        "section": len(doc.sections),
        "section ngang": sum(1 for s in doc.sections if s.page_width > s.page_height),
    }
    return summary, "\n".join(parts)


def resolve_input(path: Path) -> Path:
    if path.is_absolute() or path.exists():
        return path.resolve()
    return (ROOT / path).resolve()


def tool_versions() -> list[str]:
    import platform

    lines = [f"python {platform.python_version()}"]
    try:
        import docx

        lines.append(f"python-docx {getattr(docx, '__version__', 'không rõ')}")
    except ImportError:
        lines.append("python-docx: KHÔNG CÓ")
    try:
        import reportlab

        lines.append(f"reportlab {reportlab.__version__}")
    except ImportError:
        lines.append("reportlab: KHÔNG CÓ")
    try:
        import pypdf

        lines.append(f"pypdf {pypdf.__version__}")
    except ImportError:
        lines.append("pypdf: KHÔNG CÓ (đếm trang bằng bộ đếm thô)")
    try:
        import PIL

        lines.append(f"Pillow {PIL.__version__}")
    except ImportError:
        lines.append("Pillow: KHÔNG CÓ")
    return lines


# ----------------------------------------------------------------------------- entry
def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--input", type=Path, default=DEFAULT_INPUT, help="tệp Markdown nguồn (mặc định docs/report/report.md)")
    ap.add_argument("--outdir", type=Path, default=DEFAULT_OUTDIR,
                    help=f"thư mục ghi .docx/.pdf (mặc định {DEFAULT_OUTDIR})")
    ap.add_argument("--font-dir", help="thư mục chứa DejaVuSans*.ttf (mặc định: font của matplotlib, rồi /usr/share/fonts/truetype/dejavu)")
    ap.add_argument("--body-pt", type=float, default=9.8, help="cỡ chữ thân bài của PDF (mặc định 9.8, theo bộ xuất đã có)")
    ap.add_argument("--margin-cm", type=float, default=1.8, help="lề PDF (mặc định 1.8 cm)")
    ap.add_argument("--wide-cols", type=int, default=WIDE_TABLE_COLUMNS,
                    help=f"bảng từ bao nhiêu cột thì sang trang ngang (mặc định {WIDE_TABLE_COLUMNS}, theo bộ xuất đã có)")
    ap.add_argument("--split-heading", default=None,
                    help="tiêu đề tại đó tách thân bài và phụ lục (ví dụ '## 10. Phụ lục: bằng chứng') để đo số trang "
                         "riêng của từng phần; mặc định TẮT nên bản xuất gộp và mọi số đo cũ vẫn như cũ")
    args = ap.parse_args(argv)

    source = resolve_input(args.input)
    md = source.read_text(encoding="utf-8")
    blocks, stats, notes = parse(md, source.parent)
    outdir = args.outdir
    outdir.mkdir(parents=True, exist_ok=True)
    font_dir = find_fonts(args.font_dir)
    title = next((b.text for b in blocks if b.kind == "title"), source.stem)
    subject = "ECC Cryptanalysis & Implementation Failure Engineering (Topic 14)"

    docx_out = outdir / f"{source.stem}.docx"
    pdf_out = outdir / f"{source.stem}.pdf"
    render_docx(blocks, docx_out, title, subject, wide_cols=args.wide_cols)
    drawn, missing_glyphs = render_pdf(blocks, pdf_out, font_dir, title, subject,
                                       body_pt=args.body_pt, margin_cm=args.margin_cm,
                                       wide_cols=args.wide_cols)

    pages, how = pdf_pages(pdf_out)
    images_in_pdf = pdf_images(pdf_out)
    extracted = pdf_text(pdf_out)
    flat = _flat(extracted)
    tight = _tight(extracted)
    headings = [b for b in blocks if b.kind == "h1"]
    found_headings = sum(1 for b in headings if _flat(_plain(b.runs)) in flat)
    tables = [b for b in blocks if b.kind == "table"]
    found_tables = sum(1 for b in tables if b.rows and _flat(_plain(inline(b.rows[0][0]))) in flat)
    cells = [cell for b in tables for row in b.rows for cell in row if _tight(_plain(inline(cell)))]
    found_cells = sum(1 for cell in cells if _tight(_plain(inline(cell))) in tight)
    captions = [b for b in blocks if b.kind == "image" and b.runs]
    found_captions = sum(1 for b in captions if _flat(_plain(b.runs)) in flat)
    body_flat = _flat(_without_footer(extracted, title))
    paragraphs = [b for b in blocks if b.kind == "para"]
    found_paragraphs = sum(1 for b in paragraphs if _flat(_plain(b.runs)).strip() in body_flat)
    list_items = [item for b in blocks if b.kind in ("bullets", "numbers") for item in b.items]
    found_items = sum(1 for item in list_items if _flat(_plain(item)).strip() in body_flat)
    docx_summary, docx_all = docx_report(docx_out)
    docx_flat = _flat(docx_all)
    docx_paras = sum(1 for b in paragraphs if _flat(_plain(b.runs)).strip() in docx_flat)
    docx_cells = sum(1 for cell in cells if _tight(_plain(inline(cell))) in _tight(docx_all))
    stray_markers = sum(1 for b in blocks for runs in _runs_of(b) for r in runs if not r.code and "*" in r.text)

    print(f"nguồn            : {source}")
    print(f"từ (len(split())) : {len(md.split())}")
    print(f"khối             : {len(blocks)} ({', '.join(f'{k}={v}' for k, v in sorted(stats.items()))})")
    print(f"font             : {font_dir}")
    print(f"docx             : {docx_out} ({docx_out.stat().st_size / 1024:.0f} KB)")
    print(f"pdf              : {pdf_out} ({pdf_out.stat().st_size / 1024:.0f} KB)")
    print(f"pdf số trang     : {pages} (đo bằng {how}; bộ đếm nội bộ reportlab vẽ {drawn} trang)")
    if pages != drawn:
        print("CẢNH BÁO: hai cách đếm trang lệch nhau — số trang KHÔNG đáng tin")
    office = [shutil.which(x) for x in ("soffice", "libreoffice")]
    if any(office):
        print("docx số trang     : không đo được (script này không gọi bộ dàn trang ngoài)")
    else:
        print("docx số trang     : KHÔNG ĐO ĐƯỢC — python-docx không dàn trang, máy không có soffice/libreoffice")
    print(f"hình đã nhúng     : {stats['image']} khối ảnh; {images_in_pdf} XObject ảnh đếm được trong PDF")
    print(f"bảng đã render    : {len(tables)}")
    print(f"tiêu đề chương    : {found_headings}/{len(headings)} có mặt trong văn bản trích xuất từ PDF")
    print(f"tiêu đề bảng      : {found_tables}/{len(tables)} có mặt trong văn bản trích xuất từ PDF")
    print(f"ô bảng            : {found_cells}/{len(cells)} có mặt trong văn bản trích xuất từ PDF (bỏ mọi khoảng trắng)")
    print(f"chú thích hình    : {found_captions}/{len(captions)} có mặt trong văn bản trích xuất từ PDF")
    print(f"đoạn văn          : {found_paragraphs}/{len(paragraphs)} có mặt trong văn bản trích xuất từ PDF")
    print(f"mục danh sách     : {found_items}/{len(list_items)} có mặt trong văn bản trích xuất từ PDF")
    print(f"docx đọc lại      : {', '.join(f'{k}={v}' for k, v in docx_summary.items())}")
    print(f"docx nội dung     : {docx_paras}/{len(paragraphs)} đoạn văn và {docx_cells}/{len(cells)} ô bảng có mặt trong tệp .docx")
    print(f"glyph thiếu       : {len(missing_glyphs)} ({'; '.join(missing_glyphs[:20]) or 'không'})")
    print(f"dấu * còn sót     : {stray_markers} run không phải code còn chứa dấu * (0 = không rò rỉ markup nhấn mạnh)")
    print(f"công cụ           : {'; '.join(tool_versions())}")
    print(f"thời điểm (UTC)   : {datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}")
    print(f"định dạng PDF     : A4, thân bài {args.body_pt}pt, lề {args.margin_cm} cm, bảng ≥ {args.wide_cols} cột ở trang ngang")
    if notes:
        print("cấu trúc xử lý thêm:")
        for note in notes:
            print(f"  - {note}")

    if args.split_heading:
        # Tách tại ĐẦU DÒNG mang tiêu đề, nên phần thân bài giữ nguyên mọi thứ đứng trước nó (kể cả tiêu đề báo
        # cáo) và phần phụ lục bắt đầu đúng bằng dòng tiêu đề ấy. Hai tệp con dùng CHUNG định dạng của lần xuất
        # gộp, nên tổng số trang của chúng so sánh được với số trang gộp (bảng rộng vẫn sang trang ngang).
        idx = md.find(args.split_heading)
        if idx < 0:
            print(f"KHÔNG tách được: không tìm thấy tiêu đề {args.split_heading!r} trong {source}")
            return 2
        cut = md.rfind("\n", 0, idx) + 1
        for label, part in (("body", md[:cut]), ("appendix", md[cut:])):
            if not part.strip():
                print(f"tách {label:<8}  : rỗng (0 từ)")
                continue
            part_blocks, part_stats, _ = parse(part, source.parent)
            part_out = outdir / f"{source.stem}-{label}.pdf"
            part_drawn, part_missing = render_pdf(part_blocks, part_out, font_dir, title, subject,
                                                  body_pt=args.body_pt, margin_cm=args.margin_cm,
                                                  wide_cols=args.wide_cols)
            part_pages, part_how = pdf_pages(part_out)
            flag = "" if part_pages == part_drawn else "  CẢNH BÁO: hai cách đếm lệch nhau"
            print(f"tách {label:<8}  : {part_out} — {part_pages} trang (đo bằng {part_how}; reportlab vẽ {part_drawn}); "
                  f"{len(part.split())} từ; {len(part_blocks)} khối; {part_stats['image']} hình; "
                  f"{part_stats['table']} bảng; {len(part_missing)} glyph thiếu{flag}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
