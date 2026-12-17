#!/usr/bin/env python3
"""Export docs/report/security-architecture.md into ONE self-contained document — Word (.docx) and PDF (.pdf)
with both diagrams embedded — so the Option-2 write-up can be handed in or read on GitHub without the
figures folder. The Markdown file stays the source of truth; this script only renders it.

The Markdown is parsed with a small purpose-built reader (headings, paragraphs, quotes, bullet /
numbered lists, pipe tables, images). The ASCII fallback inside <details> and code blocks are skipped.
Tables with five or more columns are placed on landscape pages so their cells stay readable.

Tooling (document export only — deliberately NOT a lab dependency):
    uv pip install --python /tmp/ecclab-venv/bin/python python-docx reportlab
Run (needs matplotlib only for the DejaVu fonts, or pass --font-dir):
    /tmp/ecclab-venv/bin/python scripts/docs/export_security_doc.py
    → the .docx and .pdf next to the source in docs/report/ (generated on demand; not committed)
"""
from __future__ import annotations

import argparse
import html
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MD = ROOT / "docs" / "report" / "security-architecture.md"
WIDE_TABLE_COLUMNS = 5  # tables with >= this many columns go to a landscape page
INLINE = re.compile(r"(\*\*[^*]+?\*\*|`[^`]+`|\*[^*\s][^*]*?\*)")


# ----------------------------------------------------------------------------- markdown reader
@dataclass
class Run:
    text: str
    bold: bool = False
    italic: bool = False
    code: bool = False


@dataclass
class Block:
    kind: str  # title | h1 | h2 | para | quote | bullets | numbers | table | image
    text: str = ""
    runs: list[Run] = field(default_factory=list)
    rows: list[list[str]] = field(default_factory=list)  # table
    items: list[list[Run]] = field(default_factory=list)  # lists
    path: Path | None = None  # image


def inline(text: str) -> list[Run]:
    out: list[Run] = []
    text = text.replace("<br>", " · ")  # multi-item table cells (GFM line break) become a separator in Word
    for tok in INLINE.split(text):
        if not tok:
            continue
        if tok.startswith("**") and tok.endswith("**"):
            out.append(Run(tok[2:-2], bold=True))
        elif tok.startswith("`") and tok.endswith("`"):
            out.append(Run(tok[1:-1], code=True))
        elif tok.startswith("*") and tok.endswith("*") and len(tok) > 2:
            out.append(Run(tok[1:-1], italic=True))
        else:
            out.append(Run(tok))
    return out


def plain(runs: list[Run]) -> str:
    return "".join(r.text for r in runs)


def _is_table_sep(line: str) -> bool:
    cells = [c.strip() for c in line.strip().strip("|").split("|")]
    return bool(cells) and all(re.fullmatch(r":?-{3,}:?", c) for c in cells)


def parse(md: str) -> list[Block]:
    lines = md.splitlines()
    blocks: list[Block] = []
    i, n = 0, len(lines)
    in_details = False
    while i < n:
        line = lines[i]
        stripped = line.strip()
        if stripped.startswith("<details"):
            in_details = True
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
            i += 1
            while i < n and not lines[i].strip().startswith("```"):
                i += 1
            i += 1
            continue
        if stripped == "---" or not stripped or "<!-- export:skip -->" in line \
                or (stripped.startswith("<!--") and stripped.endswith("-->")):  # HTML comment = marker, not content
            i += 1
            continue
        if line.startswith("# "):
            blocks.append(Block("title", line[2:].strip(), inline(line[2:].strip())))
            i += 1
        elif line.startswith("## "):
            blocks.append(Block("h1", line[3:].strip(), inline(line[3:].strip())))
            i += 1
        elif line.startswith("### "):
            blocks.append(Block("h2", line[4:].strip(), inline(line[4:].strip())))
            i += 1
        elif line.startswith("!["):
            m = re.match(r"!\[(.*?)\]\((.*?)\)", line)
            if not m:
                raise SystemExit(f"bad image line: {line!r}")
            image = Block("image", m.group(1), path=MD.parent / m.group(2))
            i += 1
            # an italic line right below the picture (blank lines allowed) is its caption; alt text is a fallback
            while i < n and not lines[i].strip():
                i += 1
            if i < n and lines[i].startswith("*") and lines[i].endswith("*"):
                image.runs = inline(lines[i])
                i += 1
            blocks.append(image)
        elif line.startswith("|"):
            rows: list[list[str]] = []
            while i < n and lines[i].startswith("|"):
                if not _is_table_sep(lines[i]):
                    cells = [c.strip() for c in lines[i].strip().strip("|").split("|")]
                    if rows and len(cells) != len(rows[0]):
                        raise SystemExit(f"ragged table row ({len(cells)} vs {len(rows[0])}): {lines[i]!r}")
                    rows.append(cells)
                i += 1
            blocks.append(Block("table", rows=rows))
        elif line.startswith(">"):
            parts: list[str] = []
            while i < n and lines[i].startswith(">"):
                parts.append(lines[i][1:].strip())
                i += 1
            text = " ".join(p for p in parts if p)
            blocks.append(Block("quote", text, inline(text)))
        elif re.match(r"^\s*- ", line) or re.match(r"^\s*\d+\. ", line):
            kind = "bullets" if re.match(r"^\s*- ", line) else "numbers"
            items: list[list[Run]] = []
            while i < n and lines[i].strip():
                if re.match(r"^\s*- ", lines[i]) or re.match(r"^\s*\d+\. ", lines[i]):
                    items.append(inline(re.sub(r"^\s*(?:-|\d+\.)\s+", "", lines[i])))
                elif items and not lines[i].startswith(("#", "|", "!", ">")):
                    items[-1].append(Run(" " + lines[i].strip()))
                else:
                    break
                i += 1
            blocks.append(Block(kind, items=items))
        else:
            parts = [stripped]
            i += 1
            while i < n and lines[i].strip() and not lines[i].startswith(("#", "|", "![", ">", "---", "```", "- ")):
                parts.append(lines[i].strip())
                i += 1
            text = " ".join(parts)
            blocks.append(Block("para", text, inline(text)))
    return blocks


def is_wide(block: Block) -> bool:
    return block.kind == "table" and len(block.rows[0]) >= WIDE_TABLE_COLUMNS


def wide_map(blocks: list[Block]) -> list[bool]:
    """A heading is laid out landscape when the first content block after the run of headings is a wide table,
    so "## b)" + "### b.1)" + table end up together on the same landscape page."""
    flags = []
    for idx, block in enumerate(blocks):
        if block.kind in ("h1", "h2"):
            j = idx
            while j < len(blocks) and blocks[j].kind in ("h1", "h2"):
                j += 1
            flags.append(j < len(blocks) and is_wide(blocks[j]))
        else:
            flags.append(is_wide(block))
    return flags


# ----------------------------------------------------------------------------- Word
def render_docx(blocks: list[Block], out: Path) -> None:
    from docx import Document
    from docx.enum.section import WD_ORIENT, WD_SECTION
    from docx.enum.table import WD_TABLE_ALIGNMENT
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    from docx.shared import Cm, Pt, RGBColor

    doc = Document()
    doc.core_properties.title = "Lựa chọn 2 — Cấu hình/triển khai và các thành phần quan trọng về mặt bảo mật"
    doc.core_properties.author = "4rtist3"
    doc.core_properties.subject = "ECC Cryptanalysis & Implementation Failure Engineering (Topic 14)"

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
    for name, size in (("Heading 1", 16), ("Heading 2", 13), ("Title", 22)):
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

    wide = wide_map(blocks)
    for block, is_wide_page in zip(blocks, wide):
        ensure(is_wide_page)
        if block.kind == "title":
            p = doc.add_paragraph(style="Title")
            add_runs(p, block.runs)
        elif block.kind in ("h1", "h2"):
            p = doc.add_heading(level=1 if block.kind == "h1" else 2)
            add_runs(p, block.runs)
        elif block.kind == "para":
            p = doc.add_paragraph()
            add_runs(p, block.runs)
        elif block.kind == "quote":
            p = doc.add_paragraph()
            p.paragraph_format.left_indent = Cm(0.6)
            add_runs(p, [Run(r.text, bold=r.bold, italic=True, code=r.code) for r in block.runs])
        elif block.kind == "image":
            width = doc.sections[-1].page_width - doc.sections[-1].left_margin - doc.sections[-1].right_margin
            doc.add_picture(str(block.path), width=width)
            doc.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER
            if block.runs:
                cap = doc.add_paragraph()
                cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
                add_runs(cap, [Run(r.text, italic=True) for r in block.runs], size=9)
                for run in cap.runs:
                    run.font.color.rgb = RGBColor(0x55, 0x55, 0x55)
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
def find_fonts(font_dir: str | None) -> Path:
    if font_dir:
        return Path(font_dir)
    try:
        import matplotlib

        return Path(matplotlib.get_data_path()) / "fonts" / "ttf"
    except ImportError:
        for cand in (
            "/tmp/ecclab-venv/lib/python3.12/site-packages/matplotlib/mpl-data/fonts/ttf",
            "/usr/share/fonts/truetype/dejavu",
        ):
            if Path(cand, "DejaVuSans.ttf").exists():
                return Path(cand)
    raise SystemExit("DejaVu fonts not found: install matplotlib or pass --font-dir")


def render_pdf(blocks: list[Block], out: Path, font_dir: Path) -> None:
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
        Spacer,
        TableStyle,
    )

    pdfmetrics.registerFont(TTFont("DejaVu", str(font_dir / "DejaVuSans.ttf")))
    pdfmetrics.registerFont(TTFont("DejaVu-Bold", str(font_dir / "DejaVuSans-Bold.ttf")))
    pdfmetrics.registerFont(TTFont("DejaVu-Oblique", str(font_dir / "DejaVuSans-Oblique.ttf")))
    pdfmetrics.registerFont(TTFont("DejaVuMono", str(font_dir / "DejaVuSansMono.ttf")))
    pdfmetrics.registerFontFamily("DejaVu", normal="DejaVu", bold="DejaVu-Bold", italic="DejaVu-Oblique", boldItalic="DejaVu-Bold")

    def markup(runs: list[Run]) -> str:
        parts = []
        for r in runs:
            t = html.escape(r.text, quote=False)
            if r.code:
                parts.append(f'<font face="DejaVuMono" size="8.5">{t}</font>')
            elif r.bold:
                parts.append(f"<b>{t}</b>")
            elif r.italic:
                parts.append(f"<i>{t}</i>")
            else:
                parts.append(t)
        return "".join(parts)

    body = ParagraphStyle("body", fontName="DejaVu", fontSize=9.8, leading=13.6, spaceAfter=4)
    cell = ParagraphStyle("cell", parent=body, fontSize=8.2, leading=10.8, spaceAfter=0)
    head_cell = ParagraphStyle("head", parent=cell, fontName="DejaVu-Bold")
    title = ParagraphStyle("title", fontName="DejaVu-Bold", fontSize=19, leading=24, spaceAfter=8, textColor=colors.HexColor("#1F3A5F"))
    h1 = ParagraphStyle("h1", fontName="DejaVu-Bold", fontSize=14.5, leading=18, spaceBefore=12, spaceAfter=6, textColor=colors.HexColor("#1F3A5F"))
    h2 = ParagraphStyle("h2", fontName="DejaVu-Bold", fontSize=11.8, leading=15, spaceBefore=9, spaceAfter=4, textColor=colors.HexColor("#1F3A5F"))
    quote = ParagraphStyle("quote", parent=body, fontName="DejaVu-Oblique", textColor=colors.HexColor("#444444"), leftIndent=14)
    caption = ParagraphStyle("caption", parent=body, fontSize=8.5, textColor=colors.HexColor("#555555"), alignment=1, spaceAfter=8)
    bullet = ParagraphStyle("bullet", parent=body, leftIndent=16, bulletIndent=4, spaceAfter=2)

    margin = 1.8 * cm

    class Doc(BaseDocTemplate):
        def __init__(self, fn: str):
            BaseDocTemplate.__init__(self, fn, title="Lựa chọn 2 — Cấu hình/triển khai và các thành phần quan trọng về mặt bảo mật",
                                     author="4rtist3", subject="Topic 14 — ECC failure engineering")
            pw, ph = A4
            lw, lh = landscape(A4)
            fp = Frame(margin, margin, pw - 2 * margin, ph - 2 * margin, id="fp", leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0)
            fl = Frame(margin, margin, lw - 2 * margin, lh - 2 * margin, id="fl", leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0)
            self.addPageTemplates([
                PageTemplate(id="portrait", frames=[fp], pagesize=A4, onPage=self.decorate(pw)),
                PageTemplate(id="landscape", frames=[fl], pagesize=landscape(A4), onPage=self.decorate(lw)),
            ])

        @staticmethod
        def decorate(width: float):
            def draw(canvas, doc):
                canvas.saveState()
                canvas.setFont("DejaVu", 7.5)
                canvas.setFillColor(colors.HexColor("#666666"))
                canvas.drawString(margin, 1.0 * cm, "Topic 14 — Lựa chọn 2: cấu hình triển khai, thành phần quan trọng về bảo mật, rủi ro & giảm thiểu")
                canvas.drawRightString(width - margin, 1.0 * cm, f"trang {doc.page}")
                canvas.restoreState()
            return draw

    def col_widths(rows: list[list[str]], total: float, min_width: float = 1.6 * cm) -> list[float]:
        """Proportional to the longest cell (dampened), then every column is raised to a readable minimum
        and the remainder is taken proportionally from the wider ones."""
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
        data = [[Paragraph(markup(inline(t)), head_cell if r == 0 else cell) for t in row] for r, row in enumerate(block.rows)]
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
    story: list = []
    current = "portrait"
    for block, wide in zip(blocks, wide_map(blocks)):
        want = "landscape" if wide else "portrait"
        if want != current:
            if story:
                story += [NextPageTemplate(want), PageBreak()]
            current = want
        total = landscape_w if current == "landscape" else portrait_w
        if block.kind == "title":
            story.append(Paragraph(markup(block.runs), title))
        elif block.kind in ("h1", "h2"):
            story.append(Paragraph(markup(block.runs), h1 if block.kind == "h1" else h2))
        elif block.kind == "para":
            story.append(Paragraph(markup(block.runs), body))
        elif block.kind == "quote":
            story.append(Paragraph(markup(block.runs), quote))
        elif block.kind == "image":
            from PIL import Image as PILImage

            with PILImage.open(block.path) as im:
                w, h = im.size
            max_w = portrait_w
            max_h = A4[1] - 2 * margin - 3 * cm
            scale = min(max_w / w, max_h / h)
            cap_text = markup([Run(r.text, italic=True, code=r.code) for r in block.runs]) if block.runs else f"<i>{html.escape(block.text, quote=False)}</i>"
            story.append(KeepTogether([Image(str(block.path), width=w * scale, height=h * scale), Paragraph(cap_text, caption)]))
            story.append(Spacer(1, 4))
        elif block.kind == "table":
            story.append(add_table(block, total))
            story.append(Spacer(1, 8))
        elif block.kind in ("bullets", "numbers"):
            for n, item in enumerate(block.items, 1):
                mark = "•" if block.kind == "bullets" else f"{n}."
                story.append(Paragraph(markup(item), bullet, bulletText=mark))
    out.unlink(missing_ok=True)
    doc.build(story)


# ----------------------------------------------------------------------------- entry
def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--source", type=Path, default=MD)
    ap.add_argument("--out-dir", type=Path, default=MD.parent)
    ap.add_argument("--font-dir", help="directory with DejaVuSans*.ttf (default: matplotlib's bundled fonts)")
    ap.add_argument("--only", choices=("docx", "pdf"), help="render just one format")
    args = ap.parse_args(argv)
    blocks = parse(args.source.read_text(encoding="utf-8"))
    print(f"parsed {len(blocks)} blocks from {args.source.relative_to(ROOT)}")
    if args.only != "pdf":
        out = args.out_dir / (args.source.stem + ".docx")
        render_docx(blocks, out)
        print("wrote", out.relative_to(ROOT), f"{out.stat().st_size / 1024:.0f} KB")
    if args.only != "docx":
        out = args.out_dir / (args.source.stem + ".pdf")
        render_pdf(blocks, out, find_fonts(args.font_dir))
        print("wrote", out.relative_to(ROOT), f"{out.stat().st_size / 1024:.0f} KB")
    return 0


if __name__ == "__main__":
    sys.exit(main())
