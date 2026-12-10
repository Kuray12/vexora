"""VEXORA PDF report template (ReportLab, no system dependencies).

Layout: branded cover page → executive summary → numbered sections → appendix.
Every content page carries a header (logo, report title, period) and a footer
(confidentiality, "Powered by Clarus-IT", "Page X of Y").
"""

from __future__ import annotations

import io
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_RIGHT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen.canvas import Canvas
from reportlab.platypus import (
    BaseDocTemplate,
    CondPageBreak,
    Flowable,
    Frame,
    KeepTogether,
    NextPageTemplate,
    PageBreak,
    PageTemplate,
    Paragraph,
    Spacer,
    TableStyle,
)
from reportlab.platypus import Table as RLTable

from vexora.reporting.reports.document import (
    Bars,
    Block,
    Callout,
    Kpi,
    KpiRow,
    Para,
    ReportDoc,
    StackedSeries,
    Table,
    Unavailable,
)

ASSETS = Path(__file__).resolve().parent / "assets"
PAGE_W, PAGE_H = A4
MARGIN_X = 18 * mm
TOP = 24 * mm
BOTTOM = 20 * mm
FRAME_W = PAGE_W - 2 * MARGIN_X

# Palette (VEXORA light-surface tokens; cover uses the dark tokens)
NAVY = colors.HexColor("#070B14")
NAVY_2 = colors.HexColor("#0E1626")
GRID = colors.HexColor("#132036")
INK = colors.HexColor("#0B1424")
MUTED = colors.HexColor("#4A5870")
SUBTLE = colors.HexColor("#7A869A")
BORDER = colors.HexColor("#DCE2EB")
SURFACE = colors.HexColor("#F4F6FA")
ZEBRA = colors.HexColor("#F8FAFC")
TRACK = colors.HexColor("#EEF1F6")
PRIMARY = colors.HexColor("#1660E8")
CYAN = colors.HexColor("#38BDF8")
SLATE = colors.HexColor("#94A1B8")
TONE: dict[str, colors.Color] = {
    "default": PRIMARY,
    "critical": colors.HexColor("#C81E1E"),
    "high": colors.HexColor("#C2540A"),
    "warning": colors.HexColor("#A16207"),
    "success": colors.HexColor("#15803D"),
    "info": colors.HexColor("#5B6B84"),
}
TONE_BG: dict[str, colors.Color] = {
    "default": colors.HexColor("#EEF4FF"),
    "critical": colors.HexColor("#FDECEC"),
    "high": colors.HexColor("#FEF1E7"),
    "warning": colors.HexColor("#FEF7E1"),
    "success": colors.HexColor("#E9F7EE"),
    "info": colors.HexColor("#EEF1F6"),
}

_fonts_registered = False


def _register_fonts() -> None:
    global _fonts_registered
    if _fonts_registered:
        return
    for name, file in (
        ("Geist", "Geist-Regular.ttf"),
        ("Geist-Medium", "Geist-Medium.ttf"),
        ("Geist-SemiBold", "Geist-SemiBold.ttf"),
        ("Geist-Bold", "Geist-Bold.ttf"),
        ("GeistMono", "GeistMono-Regular.ttf"),
    ):
        pdfmetrics.registerFont(TTFont(name, str(ASSETS / "fonts" / file)))
    pdfmetrics.registerFontFamily(
        "Geist", normal="Geist", bold="Geist-SemiBold", italic="Geist", boldItalic="Geist-SemiBold"
    )
    _fonts_registered = True


def _styles() -> dict[str, ParagraphStyle]:
    base = ParagraphStyle("base", fontName="Geist", fontSize=9, leading=13, textColor=INK)
    return {
        "body": base,
        "muted": ParagraphStyle("muted", parent=base, textColor=MUTED, fontSize=8.5, leading=12.5),
        "small": ParagraphStyle("small", parent=base, textColor=SUBTLE, fontSize=7.5, leading=10),
        "h1": ParagraphStyle("h1", parent=base, fontName="Geist-SemiBold", fontSize=15, leading=19),
        "h2": ParagraphStyle(
            "h2",
            parent=base,
            fontName="Geist-SemiBold",
            fontSize=9.5,
            leading=13,
            spaceBefore=4,
            spaceAfter=4,
        ),
        "cell": ParagraphStyle("cell", parent=base, fontSize=7.6, leading=10),
        "cell_mono": ParagraphStyle(
            "cell_mono", parent=base, fontName="GeistMono", fontSize=7, leading=10
        ),
        "head": ParagraphStyle(
            "head",
            parent=base,
            fontName="Geist-SemiBold",
            fontSize=7.2,
            leading=9.5,
            textColor=colors.white,
        ),
        "bullet": ParagraphStyle(
            "bullet", parent=base, leftIndent=11, bulletIndent=0, spaceAfter=3
        ),
        "kpi_val": ParagraphStyle(
            "kpi_val", parent=base, fontName="Geist-SemiBold", fontSize=19, leading=23
        ),
        "kpi_lbl": ParagraphStyle(
            "kpi_lbl",
            parent=base,
            fontName="Geist-Medium",
            fontSize=7.3,
            leading=9.5,
            textColor=MUTED,
        ),
        "kpi_note": ParagraphStyle(
            "kpi_note", parent=base, fontSize=6.8, leading=9, textColor=SUBTLE
        ),
        "right": ParagraphStyle("right", parent=base, alignment=TA_RIGHT),
    }


def _p(text: str, style: ParagraphStyle) -> Paragraph:
    return Paragraph(escape(text), style)


# --------------------------------------------------------------------------- #
# Custom flowables
# --------------------------------------------------------------------------- #


class SectionTitle(Flowable):
    def __init__(self, number: int, title: str) -> None:
        super().__init__()
        self.number, self.title = number, title
        self.height = 30

    def wrap(self, aw: float, ah: float) -> tuple[float, float]:
        self.width = aw
        return aw, self.height

    def draw(self) -> None:
        c = self.canv
        c.setFillColor(PRIMARY)
        c.setFont("GeistMono", 8)
        c.drawString(0, 18, f"{self.number:02d}")
        c.setFillColor(INK)
        c.setFont("Geist-SemiBold", 15)
        c.drawString(20, 15.5, self.title)
        c.setStrokeColor(BORDER)
        c.setLineWidth(0.6)
        c.line(0, 4, self.width, 4)
        c.setStrokeColor(PRIMARY)
        c.setLineWidth(1.6)
        c.line(0, 4, 28, 4)


class BarChart(Flowable):
    """Horizontal bars with label and value (honest scale from zero)."""

    ROW = 15

    def __init__(self, block: Bars, styles: dict[str, ParagraphStyle]) -> None:
        super().__init__()
        self.b, self.styles = block, styles

    def wrap(self, aw: float, ah: float) -> tuple[float, float]:
        self.width = aw
        rows = max(1, len(self.b.items))
        self.height = 18 + rows * self.ROW + (12 if self.b.note else 0)
        return aw, self.height

    def draw(self) -> None:
        c, b = self.canv, self.b
        y = self.height - 10
        c.setFillColor(INK)
        c.setFont("Geist-SemiBold", 8.5)
        c.drawString(0, y, b.title)
        y -= 16
        if not b.items:
            c.setFillColor(SUBTLE)
            c.setFont("Geist", 8)
            c.drawString(0, y, b.empty_text)
            return
        label_w = self.width * 0.32
        value_w = 46
        track_w = self.width - label_w - value_w - 8
        vmax = max(v for _, v in b.items) or 1
        total = sum(v for _, v in b.items)
        for label, value in b.items:
            c.setFillColor(MUTED)
            c.setFont("Geist", 7.8)
            text = (
                label
                if pdfmetrics.stringWidth(label, "Geist", 7.8) < label_w - 6
                else label[:34] + "…"
            )
            c.drawString(0, y + 1, text)
            c.setFillColor(TRACK)
            c.roundRect(label_w, y - 1, track_w, 8, 1.5, stroke=0, fill=1)
            if value:
                c.setFillColor(TONE[b.tone])
                c.roundRect(
                    label_w, y - 1, max(2, track_w * value / vmax), 8, 1.5, stroke=0, fill=1
                )
            c.setFillColor(INK)
            c.setFont("Geist-Medium", 7.8)
            pct = f"{round(100 * value / total)}%" if total else ""
            c.drawRightString(self.width, y + 0.5, f"{value}")
            c.setFillColor(SUBTLE)
            c.setFont("Geist", 6.8)
            c.drawRightString(self.width - 20, y + 0.5, pct)
            y -= self.ROW
        if b.note:
            c.setFillColor(SUBTLE)
            c.setFont("Geist", 7)
            c.drawString(0, y + 4, b.note)


def _nice_step(raw: float) -> int:
    """Smallest 1/2/2.5/5 x 10^n step >= raw (integer counts only)."""
    for base in (1, 10, 100, 1000, 10000, 100000):
        for m in (1, 2, 2.5, 5):
            s = m * base
            if s >= raw and float(s).is_integer():
                return int(s)
    return int(raw) + 1


class ColumnChart(Flowable):
    """Vertical grouped columns per time bucket with gridlines and legend."""

    H = 128

    def __init__(self, block: StackedSeries) -> None:
        super().__init__()
        self.b = block

    def wrap(self, aw: float, ah: float) -> tuple[float, float]:
        self.width = aw
        self.height = self.H + 34
        return aw, self.height

    def draw(self) -> None:
        c, b = self.canv, self.b
        top = self.height - 10
        c.setFillColor(INK)
        c.setFont("Geist-SemiBold", 8.5)
        c.drawString(0, top, b.title)
        # legend
        x = self.width
        for name, tone, _ in reversed(b.series):
            w = pdfmetrics.stringWidth(name, "Geist", 7.5)
            x -= w
            c.setFillColor(MUTED)
            c.setFont("Geist", 7.5)
            c.drawString(x, top, name)
            x -= 10
            c.setFillColor(TONE[tone])
            c.rect(x, top, 7, 7, stroke=0, fill=1)
            x -= 12
        all_vals = [v for _, _, vals in b.series for v in vals]
        if not b.buckets or not any(all_vals):
            c.setFillColor(SUBTLE)
            c.setFont("Geist", 8)
            c.drawString(0, top - 20, b.empty_text)
            return
        axis_w = 26
        plot_x, plot_y = axis_w, 16
        plot_w, plot_h = self.width - axis_w, self.H - 20
        vmax = max(all_vals)
        step = _nice_step(vmax / 4)
        ymax = step * 4
        while ymax < vmax:
            ymax += step
        c.setFont("Geist", 6.5)
        ticks = int(ymax // step)
        for i in range(ticks + 1):
            gy = plot_y + plot_h * i / ticks
            c.setStrokeColor(TRACK if i else BORDER)
            c.setLineWidth(0.5)
            c.line(plot_x, gy, plot_x + plot_w, gy)
            c.setFillColor(SUBTLE)
            c.drawRightString(plot_x - 4, gy - 2, str(step * i))
        n = len(b.buckets)
        slot = plot_w / n
        group_w = min(slot * 0.72, 26)
        bar_w = group_w / len(b.series)
        label_every = max(1, -(-n // 14))
        for i, label in enumerate(b.buckets):
            gx = plot_x + slot * i + (slot - group_w) / 2
            for j, (_, tone, vals) in enumerate(b.series):
                v = vals[i]
                if v:
                    c.setFillColor(TONE[tone])
                    h = plot_h * v / ymax
                    c.rect(gx + j * bar_w, plot_y, bar_w - 0.6, h, stroke=0, fill=1)
            if i % label_every == 0:
                c.setFillColor(SUBTLE)
                c.setFont("Geist", 6.3)
                c.drawCentredString(plot_x + slot * i + slot / 2, plot_y - 9, label)


# --------------------------------------------------------------------------- #
# Block rendering
# --------------------------------------------------------------------------- #


def _kpi_row(items: list[Kpi], st: dict[str, ParagraphStyle]) -> RLTable:
    cells = []
    for k in items:
        val = ParagraphStyle(
            "v", parent=st["kpi_val"], textColor=INK if k.tone == "default" else TONE[k.tone]
        )
        inner = [_p(k.label.upper(), st["kpi_lbl"]), Spacer(1, 3), _p(k.value, val)]
        if k.note:
            inner.append(_p(k.note, st["kpi_note"]))
        cells.append(inner)
    n = len(items)
    gap = 6
    w = (FRAME_W - gap * (n - 1)) / n
    data = [[]]
    widths = []
    for i, cell in enumerate(cells):
        data[0].append(cell)
        widths.append(w)
        if i < n - 1:
            data[0].append("")
            widths.append(gap)
    t = RLTable(data, colWidths=widths)
    style = [("VALIGN", (0, 0), (-1, -1), "TOP")]
    for i, k in enumerate(items):
        col = i * 2
        style += [
            ("BOX", (col, 0), (col, 0), 0.6, BORDER),
            ("BACKGROUND", (col, 0), (col, 0), colors.white),
            ("LINEABOVE", (col, 0), (col, 0), 2, TONE[k.tone] if k.tone != "default" else PRIMARY),
            ("LEFTPADDING", (col, 0), (col, 0), 9),
            ("RIGHTPADDING", (col, 0), (col, 0), 8),
            ("TOPPADDING", (col, 0), (col, 0), 8),
            ("BOTTOMPADDING", (col, 0), (col, 0), 9),
        ]
    t.setStyle(TableStyle(style))
    return t


def _table(b: Table, st: dict[str, ParagraphStyle]) -> list[Flowable]:
    out: list[Flowable] = []
    if b.title:
        # Never leave a table title orphaned at the bottom of a page.
        out += [CondPageBreak(90), _p(b.title, st["h2"])]
    if not b.rows:
        out.append(_p(b.empty_text, st["small"]))
        out.append(Spacer(1, 6))
        return out
    rel = b.widths or [1] * len(b.columns)
    tot = sum(rel)
    widths = [FRAME_W * r / tot for r in rel]
    data: list[list[Any]] = [[_p(h.upper(), st["head"]) for h in b.columns]]
    for row in b.rows:
        data.append(
            [
                _p(str(v), st["cell_mono"] if i in b.mono_columns else st["cell"])
                for i, v in enumerate(row)
            ]
        )
    t = RLTable(data, colWidths=widths, repeatRows=1)
    style = [
        ("BACKGROUND", (0, 0), (-1, 0), INK),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING", (0, 0), (-1, -1), 3.6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3.6),
        ("LINEBELOW", (0, 1), (-1, -1), 0.4, BORDER),
    ]
    for r in range(1, len(data)):
        if r % 2 == 0:
            style.append(("BACKGROUND", (0, r), (-1, r), ZEBRA))
    t.setStyle(TableStyle(style))
    out.append(t)
    if b.note:
        out += [Spacer(1, 3), _p(b.note, st["small"])]
    out.append(Spacer(1, 8))
    return out


def _callout(b: Callout, st: dict[str, ParagraphStyle]) -> RLTable:
    title = ParagraphStyle(
        "ct", parent=st["body"], fontName="Geist-SemiBold", fontSize=8.5, textColor=TONE[b.tone]
    )
    # one row per line, so a long callout splits across pages instead of failing the layout
    bullet = "•"
    rows = [[_p(b.title, title)]] + [[_p(f"{bullet} {line}", st["muted"])] for line in b.lines]
    t = RLTable(rows, colWidths=[FRAME_W], splitByRow=1)
    t.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), TONE_BG[b.tone]),
                ("LINEBEFORE", (0, 0), (0, -1), 2.4, TONE[b.tone]),
                ("LEFTPADDING", (0, 0), (-1, -1), 10),
                ("TOPPADDING", (0, 0), (-1, -1), 1),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 1),
                ("TOPPADDING", (0, 0), (-1, 0), 7),
                ("BOTTOMPADDING", (0, 0), (-1, 0), 3),
                ("BOTTOMPADDING", (0, -1), (-1, -1), 8),
            ]
        )
    )
    return t


def _unavailable(b: Unavailable, st: dict[str, ParagraphStyle]) -> RLTable:
    """Dashed, neutral box: the section exists in the report but has no data source."""
    denied = b.kind == "insufficient_permission"
    head = ParagraphStyle(
        "uh", parent=st["body"], fontName="Geist-SemiBold", fontSize=8.8, textColor=MUTED
    )
    tag = ParagraphStyle(
        "ut",
        parent=st["small"],
        fontName="Geist-SemiBold",
        fontSize=6.8,
        textColor=TONE["warning"] if not denied else TONE["info"],
    )
    inner: list[Flowable] = [
        _p("SECTION OMITTED" if denied else "NO DATA SOURCE IN THIS INSTALLATION", tag),
        Spacer(1, 3),
        _p(b.reason, head),
    ]

    def line(label: str, text: str) -> Paragraph:
        return Paragraph(
            f"<font name='Geist-SemiBold' color='#4A5870'>{escape(label)}</font>  {escape(text)}",
            st["muted"],
        )

    rows: list[Flowable] = []
    if b.how_to_enable:
        rows.append(line("How to enable", b.how_to_enable))
    if b.prerequisites:
        rows.append(line("Prerequisites", " · ".join(b.prerequisites)))
    if b.planned_contents:
        rows.append(line("Will contain", " · ".join(b.planned_contents)))
    if rows:
        inner += [Spacer(1, 3), *rows]
    t = RLTable([[inner]], colWidths=[FRAME_W])
    t.setStyle(
        TableStyle(
            [
                ("BOX", (0, 0), (-1, -1), 0.8, colors.HexColor("#B8C2D3"), None, (3, 2)),
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#FAFBFD")),
                ("LEFTPADDING", (0, 0), (-1, -1), 12),
                ("RIGHTPADDING", (0, 0), (-1, -1), 12),
                ("TOPPADDING", (0, 0), (-1, -1), 9),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
            ]
        )
    )
    return t


def _block(b: Block, st: dict[str, ParagraphStyle]) -> list[Flowable]:
    if isinstance(b, Unavailable):
        return [_unavailable(b, st), Spacer(1, 8)]
    if isinstance(b, KpiRow):
        return [_kpi_row(b.items, st), Spacer(1, 10)]
    if isinstance(b, Bars):
        return [BarChart(b, st), Spacer(1, 8)]
    if isinstance(b, StackedSeries):
        out: list[Flowable] = [ColumnChart(b)]
        if b.note:
            out.append(_p(b.note, st["small"]))
        return [*out, Spacer(1, 8)]
    if isinstance(b, Table):
        return _table(b, st)
    if isinstance(b, Callout):
        return [_callout(b, st), Spacer(1, 8)]
    if isinstance(b, Para):
        return [_p(b.text, st["body"]), Spacer(1, 6)]
    raise TypeError(type(b))


# --------------------------------------------------------------------------- #
# Page decoration
# --------------------------------------------------------------------------- #


def _draw_cover(c: Canvas, doc: ReportDoc, st: dict[str, ParagraphStyle]) -> None:
    band_h = PAGE_H * 0.58
    band_y = PAGE_H - band_h
    c.setFillColor(NAVY)
    c.rect(0, band_y, PAGE_W, band_h, stroke=0, fill=1)
    # structural grid
    c.setStrokeColor(GRID)
    c.setLineWidth(0.4)
    x = 0.0
    while x <= PAGE_W:
        c.line(x, band_y, x, PAGE_H)
        x += 28
    y = band_y
    while y <= PAGE_H:
        c.line(0, y, PAGE_W, y)
        y += 28
    # soft panel behind the title for contrast against the grid
    c.setFillColor(NAVY_2)
    c.rect(MARGIN_X - 10, band_y + 64, PAGE_W - 2 * MARGIN_X + 20, 210, stroke=0, fill=1)

    logo = ASSETS / "vexora-logo-dark.png"
    c.drawImage(
        str(logo),
        MARGIN_X,
        PAGE_H - 26 * mm,
        height=21,
        width=21 * 3.75,
        preserveAspectRatio=True,
        mask="auto",
        anchor="sw",
    )
    # confidentiality tag
    tag = "CONFIDENTIAL"
    tw = pdfmetrics.stringWidth(tag, "Geist-SemiBold", 7) + 7 * 1.2 + 14
    c.setStrokeColor(colors.HexColor("#F04444"))
    c.setFillColor(colors.HexColor("#F04444"))
    c.setLineWidth(0.8)
    c.roundRect(PAGE_W - MARGIN_X - tw, PAGE_H - 24.5 * mm, tw, 15, 2, stroke=1, fill=0)
    c.setFont("Geist-SemiBold", 7)
    c.drawString(PAGE_W - MARGIN_X - tw + 7, PAGE_H - 24.5 * mm + 4.6, tag, charSpace=1.2)

    ty = band_y + 236
    c.setFillColor(CYAN)
    c.setFont("Geist-SemiBold", 8.5)
    c.drawString(MARGIN_X, ty, doc.type_label.upper(), charSpace=1.6)
    title_style = ParagraphStyle(
        "ct", fontName="Geist-Bold", fontSize=28, leading=33, textColor=colors.white
    )
    para = Paragraph(escape(doc.title), title_style)
    _, h = para.wrap(PAGE_W - 2 * MARGIN_X, 120)
    para.drawOn(c, MARGIN_X, ty - 14 - h)
    sub = Paragraph(
        escape(doc.subtitle),
        ParagraphStyle("cs", fontName="Geist", fontSize=10.5, leading=15, textColor=SLATE),
    )
    _, sh = sub.wrap(PAGE_W - 2 * MARGIN_X - 40, 80)
    sub.drawOn(c, MARGIN_X, ty - 24 - h - sh)
    c.setFillColor(colors.white)
    c.setFont("Geist-Medium", 12)
    c.drawString(MARGIN_X, band_y + 84, doc.period_label)
    c.setFillColor(SLATE)
    c.setFont("Geist", 8.5)
    c.drawString(MARGIN_X, band_y + 72, f"Timezone {doc.timezone}")
    c.setFillColor(PRIMARY)
    c.rect(MARGIN_X, band_y - 1.5, 64, 3, stroke=0, fill=1)

    # metadata grid
    meta = [
        ("Organisation", doc.organization or "Not configured"),
        ("Reporting period", doc.period_label),
        ("Timezone", doc.timezone),
        ("Generated", doc.generated_at_label),
        ("Generated by", doc.generated_by),
        ("Report ID", doc.report_id),
    ]
    col_w = (PAGE_W - 2 * MARGIN_X) / 2
    y0 = band_y - 30
    for i, (k, v) in enumerate(meta):
        cx = MARGIN_X + (i % 2) * col_w
        cy = y0 - (i // 2) * 38
        c.setFillColor(SUBTLE)
        c.setFont("Geist-Medium", 6.8)
        c.drawString(cx, cy, k.upper(), charSpace=0.8)
        c.setFillColor(INK)
        c.setFont(
            "GeistMono" if k == "Report ID" else "Geist-Medium", 8.5 if k == "Report ID" else 10
        )
        c.drawString(cx, cy - 14, v[:60])

    notice = Paragraph(
        "<font name='Geist-SemiBold'>Handling notice.</font> This report contains "
        "security-sensitive information about the organisation's environment and its users. "
        "Distribution is restricted to authorised personnel. Figures are computed from records "
        "stored in this VEXORA installation; the <i>Data coverage</i> section states what is "
        "and is not included.",
        ParagraphStyle("n", fontName="Geist", fontSize=7.8, leading=11.5, textColor=MUTED),
    )
    nt = RLTable([[notice]], colWidths=[PAGE_W - 2 * MARGIN_X])
    nt.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), SURFACE),
                ("LINEBEFORE", (0, 0), (0, -1), 2.4, PRIMARY),
                ("LEFTPADDING", (0, 0), (-1, -1), 11),
                ("RIGHTPADDING", (0, 0), (-1, -1), 11),
                ("TOPPADDING", (0, 0), (-1, -1), 9),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
            ]
        )
    )
    nt.wrap(PAGE_W - 2 * MARGIN_X, 200)
    nt.drawOn(c, MARGIN_X, 30 * mm)

    c.setStrokeColor(BORDER)
    c.setLineWidth(0.6)
    c.line(MARGIN_X, 18 * mm, PAGE_W - MARGIN_X, 18 * mm)
    c.setFillColor(SUBTLE)
    c.setFont("Geist", 7.5)
    c.drawString(MARGIN_X, 13 * mm, "VEXORA AI-CARES CIT · Intelligence Without Boundaries")
    c.setFont("Geist", 7.5)
    c.drawRightString(
        PAGE_W - MARGIN_X - pdfmetrics.stringWidth("Clarus-IT", "Geist-SemiBold", 7.5),
        13 * mm,
        "Powered by ",
    )
    c.setFillColor(INK)
    c.setFont("Geist-SemiBold", 7.5)
    c.drawRightString(PAGE_W - MARGIN_X, 13 * mm, "Clarus-IT")


def _draw_content_chrome(c: Canvas, doc: ReportDoc) -> None:
    logo = ASSETS / "vexora-logo-light.png"
    c.drawImage(
        str(logo),
        MARGIN_X,
        PAGE_H - 15 * mm,
        height=12,
        width=12 * 3.75,
        preserveAspectRatio=True,
        mask="auto",
        anchor="sw",
    )
    c.setFillColor(MUTED)
    c.setFont("Geist-Medium", 7.5)
    c.drawRightString(PAGE_W - MARGIN_X, PAGE_H - 13 * mm, doc.title)
    c.setFillColor(SUBTLE)
    c.setFont("Geist", 7)
    c.drawRightString(PAGE_W - MARGIN_X, PAGE_H - 16.6 * mm, doc.period_label)
    c.setStrokeColor(BORDER)
    c.setLineWidth(0.6)
    c.line(MARGIN_X, PAGE_H - 19 * mm, PAGE_W - MARGIN_X, PAGE_H - 19 * mm)
    # footer (page number drawn by NumberedCanvas)
    c.line(MARGIN_X, 14 * mm, PAGE_W - MARGIN_X, 14 * mm)
    c.setFillColor(SUBTLE)
    c.setFont("Geist", 6.8)
    c.drawString(MARGIN_X, 9.5 * mm, f"Confidential · Report {doc.report_id[:8]}")
    label = "Powered by "
    total_w = pdfmetrics.stringWidth(label, "Geist", 6.8) + pdfmetrics.stringWidth(
        "Clarus-IT", "Geist-SemiBold", 6.8
    )
    x = PAGE_W / 2 - total_w / 2
    c.drawString(x, 9.5 * mm, label)
    c.setFillColor(INK)
    c.setFont("Geist-SemiBold", 6.8)
    c.drawString(x + pdfmetrics.stringWidth(label, "Geist", 6.8), 9.5 * mm, "Clarus-IT")


class NumberedCanvas(Canvas):
    """Two-pass canvas so every page can show "Page X of Y"."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._saved: list[dict[str, Any]] = []

    def showPage(self) -> None:
        self._saved.append(dict(self.__dict__))
        self._startPage()

    def _on_total(self, total: int) -> None:
        pass

    def save(self) -> None:
        total = len(self._saved)
        self._on_total(total)
        for state in self._saved:
            self.__dict__.update(state)
            if self._pageNumber > 1:
                self.setFillColor(SUBTLE)
                self.setFont("Geist", 6.8)
                self.drawRightString(
                    PAGE_W - MARGIN_X, 9.5 * mm, f"Page {self._pageNumber} of {total}"
                )
            super().showPage()
        super().save()


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #


def render_pdf(doc: ReportDoc) -> tuple[bytes, int]:
    _register_fonts()
    st = _styles()
    buf = io.BytesIO()
    tpl = BaseDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=MARGIN_X,
        rightMargin=MARGIN_X,
        topMargin=TOP,
        bottomMargin=BOTTOM,
        title=doc.title,
        author="VEXORA AI-CARES CIT",
        subject=f"{doc.type_label} · {doc.period_label}",
        creator="VEXORA AI-CARES CIT",
    )
    frame = Frame(
        MARGIN_X,
        BOTTOM,
        FRAME_W,
        PAGE_H - TOP - BOTTOM,
        id="content",
        leftPadding=0,
        rightPadding=0,
        topPadding=6,
        bottomPadding=0,
    )
    tpl.addPageTemplates(
        [
            PageTemplate(id="cover", frames=[frame], onPage=lambda c, d: _draw_cover(c, doc, st)),
            PageTemplate(
                id="content", frames=[frame], onPage=lambda c, d: _draw_content_chrome(c, doc)
            ),
        ]
    )

    story: list[Flowable] = [NextPageTemplate("content"), PageBreak()]

    # Executive summary
    story.append(SectionTitle(1, "Executive summary"))
    story.append(Spacer(1, 10))
    story.append(_kpi_row(doc.kpis, st))
    story.append(Spacer(1, 14))
    story.append(_p("Key observations", st["h2"]))
    for h in doc.highlights:
        story.append(Paragraph(escape(h), st["bullet"], bulletText="•"))
    story.append(Spacer(1, 12))
    story.append(_p("Data coverage", st["h2"]))
    cov_rows = [
        [
            _p(ci.label, st["cell"]),
            Paragraph(
                "<font color='#15803D'>Included</font>"
                if ci.included
                else "<font color='#A16207'>Not available</font>",
                ParagraphStyle("s", parent=st["cell"], fontName="Geist-SemiBold"),
            ),
            _p(ci.note, st["cell"]),
        ]
        for ci in doc.coverage
    ]
    cov = RLTable(
        [[_p(h, st["head"]) for h in ("SOURCE", "STATUS", "NOTE")], *cov_rows],
        colWidths=[FRAME_W * 0.38, FRAME_W * 0.15, FRAME_W * 0.47],
        repeatRows=1,
    )
    cov.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), INK),
                ("LINEBELOW", (0, 1), (-1, -1), 0.4, BORDER),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ("LEFTPADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(cov)

    for i, section in enumerate(doc.sections, start=2):
        story.append(CondPageBreak(160))
        head: list[Flowable] = [Spacer(1, 16), SectionTitle(i, section.title), Spacer(1, 6)]
        if section.intro:
            head += [_p(section.intro, st["muted"]), Spacer(1, 8)]
        blocks = [f for b in section.blocks for f in _block(b, st)]
        # keep the heading with its first block
        first = blocks[:1]
        story.append(KeepTogether(head + first))
        story.extend(blocks[1:])

    story.append(CondPageBreak(180))
    story += [Spacer(1, 16), SectionTitle(len(doc.sections) + 2, "About this report"), Spacer(1, 8)]
    for m in doc.methodology:
        story.append(Paragraph(escape(m), st["bullet"], bulletText="•"))

    pages: list[int] = []

    class _Canvas(NumberedCanvas):  # per-render: no shared mutable state across threads
        def _on_total(self, total: int) -> None:
            pages.append(total)

    tpl.build(story, canvasmaker=_Canvas)
    return buf.getvalue(), pages[-1]
