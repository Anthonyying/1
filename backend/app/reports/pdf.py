"""PDF 匯出。

日誌中的文字由攻擊者控制，而 ReportLab 的 Paragraph 會解讀標記（包括會讀取檔案或網址的
<img>），因此所有文字都必須先經過 _text 跳脫。
"""

import io
import re
from datetime import datetime
from functools import cache
from itertools import pairwise
from pathlib import Path
from threading import Lock
from typing import Any
from xml.sax.saxutils import escape
from zoneinfo import ZoneInfo

from reportlab.graphics.shapes import Drawing, Line, PolyLine, Rect, String
from reportlab.lib.colors import HexColor, white
from reportlab.lib.enums import TA_RIGHT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    CondPageBreak,
    KeepTogether,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from app.reports.labels import format_value, local_time
from app.schemas.report import ReportColumn, ReportDocument, ReportSection, ValueType

FONT, BOLD = "NotoSansTC", "NotoSansTC-Bold"
FONT_DIR = Path(__file__).parent / "fonts"
INK, MUTED, LINE, SHADE = (HexColor(x) for x in ("#16202a", "#5a6875", "#d5dce2", "#f2f5f7"))
SERIES = [HexColor(x) for x in ("#2370cd", "#d9540f", "#00896f")]
SEVERITY_COLORS = {
    "critical": HexColor("#b3261e"),
    "high": HexColor("#e8743b"),
    "medium": HexColor("#f0b429"),
    "low": HexColor("#8fa5b8"),
}
MARGIN = 16 * mm
WIDTH = A4[0] - 2 * MARGIN
# 表格的一列不能跨頁，因此限制每格的行數；完整文字在 CSV
MAX_CELL_LINES = 30
CELL_PADDING = 4
WIDE = {"title", "reasons", "steps"}
NUMERIC = {ValueType.NUMBER, ValueType.BYTES, ValueType.PERCENT}
_UNPRINTABLE = re.compile(r"[\x00-\x09\x0b-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2066-\u2069]")


_render_lock = Lock()


@cache
def _register_fonts() -> None:
    pdfmetrics.registerFont(TTFont(FONT, FONT_DIR / "NotoSansTC-Regular.ttf"))
    pdfmetrics.registerFont(TTFont(BOLD, FONT_DIR / "NotoSansTC-Bold-Common.ttf"))


def _style(name: str, size: float, **options: Any) -> ParagraphStyle:
    values = {"fontName": FONT, "leading": size * 1.45, "textColor": INK, "wordWrap": "CJK"}
    return ParagraphStyle(name, fontSize=size, **(values | options))


TITLE = _style("title", 18, fontName=BOLD, spaceAfter=4)
HEADING = _style("heading", 12, fontName=BOLD, spaceBefore=12, spaceAfter=4)
BODY = _style("body", 10)
NOTE = _style("note", 8.5, textColor=MUTED, spaceAfter=4)
WARNING = _style(
    "warning", 9.5, backColor=HexColor("#fff4d6"), borderPadding=6, spaceBefore=10, spaceAfter=8
)
CELL = _style("cell", 7.5)
CELL_RIGHT = _style("cell-right", 7.5, alignment=TA_RIGHT)
HEAD = _style("head", 7.5, textColor=MUTED)
HEAD_RIGHT = _style("head-right", 7.5, textColor=MUTED, alignment=TA_RIGHT)
METRIC = _style("metric", 14, fontName=BOLD)


def _text(value: str, limit: int = 2000) -> str:
    """移除無法顯示與會改變文字方向的字元，截斷，再跳脫標記。"""
    value = _UNPRINTABLE.sub("", value)
    if len(value) > limit:
        value = value[:limit] + "…"
    return escape(value).replace("\n", "<br/>")


def _column_widths(columns: list[ReportColumn]) -> list[float]:
    """依欄位類型給固定寬度，剩餘寬度分給文字較長的欄位。"""

    def fixed(column: ReportColumn) -> float | None:
        if column.key in WIDE:
            return None
        if column.key == "username":
            return 18 * mm
        return {
            ValueType.TIME: 27 * mm,
            ValueType.SEVERITY: 13 * mm,
            ValueType.ALERT_STATUS: 16 * mm,
            ValueType.EVENT_TYPE: 18 * mm,
            ValueType.DETECTOR: 28 * mm,
            ValueType.TEXT: 23 * mm,
        }.get(column.type, max(13 * mm, len(column.label) * 7.5 + 8))

    widths = [fixed(column) for column in columns]
    flexible = widths.count(None)
    left = WIDTH - sum(width or 0 for width in widths)
    if flexible:
        weights = [2.0 if column.key == "reasons" else 1.0 for column in columns]
        total = sum(w for w, width in zip(weights, widths, strict=True) if width is None)
        return [
            left * weight / total if width is None else width
            for weight, width in zip(weights, widths, strict=True)
        ]
    return [width * WIDTH / (WIDTH - left) for width in widths if width]


def _table(section: ReportSection, zone: ZoneInfo) -> Table:
    widths = _column_widths(section.columns)

    def cell(value: Any, column: ReportColumn, width: float) -> Paragraph:
        text = format_value(value, column.type, zone)
        if column.key != "steps":  # 只有我們自己撰寫的建議步驟可以換行
            text = " ".join(text.split())
        # 以全形字寬估算，是每行字數的下限
        limit = int((width - 4 * CELL_PADDING) / CELL.fontSize) * MAX_CELL_LINES
        return Paragraph(_text(text, limit), CELL_RIGHT if column.type in NUMERIC else CELL)

    head = [
        Paragraph(_text(column.label), HEAD_RIGHT if column.type in NUMERIC else HEAD)
        for column in section.columns
    ]
    rows = [
        [
            cell(row.get(column.key), column, width)
            for column, width in zip(section.columns, widths, strict=True)
        ]
        for row in section.rows
    ]
    style = [
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("BACKGROUND", (0, 0), (-1, 0), SHADE),
        ("LINEBELOW", (0, 0), (-1, -1), 0.4, LINE),
        ("LEFTPADDING", (0, 0), (-1, -1), CELL_PADDING),
        ("RIGHTPADDING", (0, 0), (-1, -1), CELL_PADDING),
        ("TOPPADDING", (0, 0), (-1, -1), 2.5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
    ]
    for index, column in enumerate(section.columns):
        if column.type is ValueType.SEVERITY:
            style += [
                ("LINEBEFORE", (index, number), (index, number), 2.5, SEVERITY_COLORS[level])
                for number, row in enumerate(section.rows, 1)
                if (level := row.get(column.key)) in SEVERITY_COLORS
            ]
    for index, (left, right) in enumerate(pairwise(section.columns), 1):
        if left.type in NUMERIC and right.type not in NUMERIC:
            # 靠右的數字後面接靠左的文字時，需要更多間隔
            style.append(("LEFTPADDING", (index, 0), (index, -1), 3 * CELL_PADDING))
    return Table(
        [head, *rows],
        colWidths=widths,
        repeatRows=1,
        style=TableStyle(style),
    )


def _nice_ceiling(value: float) -> int:
    """讓座標軸的上限與中點都是容易閱讀的數字。"""
    unit = 1
    while value > 10 * unit:
        unit *= 10
    return next(factor * unit for factor in (2, 4, 6, 8, 10) if value <= factor * unit)


def _chart(section: ReportSection, zone: ZoneInfo) -> Drawing:
    """時間序列圖。完整數值在 CSV，因此只標示座標軸。"""
    height, left, right, bottom, top = 46 * mm, 44, 8, 16, 20
    plot_w, plot_h = WIDTH - left - right, height - bottom - top
    series = section.columns[1:]
    times = [datetime.fromisoformat(str(row["ts"])).astimezone(zone) for row in section.rows]
    values = [[float(row[column.key] or 0) for column in series] for row in section.rows]
    stacked = section.chart == "stacked"
    peak = max((sum(row) if stacked else max(row) for row in values), default=0)
    scale = 1
    if series[0].type is ValueType.BYTES:
        while peak / scale >= 1024:
            scale *= 1024
    ceiling = _nice_ceiling(peak / scale) * scale
    colors = (
        [SEVERITY_COLORS[column.key] for column in series] if stacked else SERIES[: len(series)]
    )
    drawing = Drawing(WIDTH, height)

    def label(x: float, y: float, text: str, anchor: str = "start") -> float:
        drawing.add(
            String(x, y, text, fontName=FONT, fontSize=7.5, fillColor=MUTED, textAnchor=anchor)
        )
        return pdfmetrics.stringWidth(text, FONT, 7.5)

    x = float(left)
    for column, color in zip(series, colors, strict=True):
        drawing.add(Rect(x, height - 9, 9, 5, fillColor=color, strokeColor=None))
        x += 12 + label(x + 12, height - 10, column.label) + 14
    for part in (0, 0.5, 1):
        y = bottom + plot_h * part
        drawing.add(Line(left, y, left + plot_w, y, strokeColor=LINE, strokeWidth=0.5))
        value = ceiling * part
        label(left - 5, y - 2.5, format_value(int(value), series[0].type, zone), "end")

    slot = plot_w / len(times)
    whole_days = len(times) > 1 and (times[1] - times[0]).days >= 1
    every = max(1, -(-len(times) // 8))
    for index in range(0, len(times), every):
        moment = times[index]
        long_range = (times[-1] - times[0]).days >= 1
        text = f"{moment:%m/%d}" if whole_days or long_range else f"{moment:%H:%M}"
        # 長條標在中央；折線的點在時段起點
        label(left + slot * (index + (0.5 if stacked else 0)), 4, text, "middle")

    if stacked:
        bar = min(slot * 0.8, 14)
        for index, row in enumerate(values):
            y = float(bottom)
            for value, color in zip(row, colors, strict=True):
                size = plot_h * value / ceiling
                if size:
                    drawing.add(
                        Rect(
                            left + slot * (index + 0.5) - bar / 2,
                            y,
                            bar,
                            size,
                            fillColor=color,
                            strokeColor=white,
                            strokeWidth=0.4,
                        )
                    )
                y += size
    else:
        for number, color in enumerate(colors):
            points: list[float] = []
            for index, row in enumerate(values):
                points += [left + slot * index, bottom + plot_h * row[number] / ceiling]
            if len(values) == 1:
                points += [left + slot, points[1]]
            drawing.add(PolyLine(points, strokeColor=color, strokeWidth=1.4))
    return drawing


def _metrics(report: ReportDocument, zone: ZoneInfo) -> Table:
    per_row = 5
    cells: list[Any] = [
        [
            Paragraph(_text(format_value(metric.value, metric.type, zone)), METRIC),
            Paragraph(_text(metric.label), NOTE),
        ]
        for metric in report.content.metrics
    ]
    cells += [""] * (-len(cells) % per_row)
    return Table(
        [cells[n : n + per_row] for n in range(0, len(cells), per_row)],
        colWidths=[WIDTH / per_row] * per_row,
        style=TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LINEABOVE", (0, 0), (-1, -1), 0.4, LINE),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
            ]
        ),
    )


def _section(section: ReportSection, zone: ZoneInfo) -> list[Any]:
    heading = [Paragraph(_text(section.title), HEADING)]
    if section.note:
        heading.append(Paragraph(_text(section.note), NOTE))
    empty = not section.rows or (
        section.chart
        and not any(row[col.key] for row in section.rows for col in section.columns[1:])
    )
    if empty:
        return [KeepTogether([*heading, Paragraph("這段期間沒有資料。", NOTE)])]
    if section.chart:
        return [KeepTogether([*heading, _chart(section, zone)])]
    # 避免標題單獨留在頁尾
    return [CondPageBreak(40 * mm), *heading, _table(section, zone)]


def render_pdf(report: ReportDocument) -> bytes:
    # 字型物件由所有 PDF 共用，且會記錄用過的字元，因此一次只轉換一份
    with _render_lock:
        _register_fonts()
        return _render(report)


def _render(report: ReportDocument) -> bytes:
    content = report.content
    zone = ZoneInfo(content.timezone)
    start, end = (local_time(x, zone)[:16] for x in (report.period_start, report.period_end))
    created = local_time(report.created_at, zone)[:16]
    story: list[Any] = [
        Paragraph(_text(report.title), TITLE),
        Paragraph(_text(f"期間：{start} 至 {end}（{content.timezone} 時間）"), NOTE),
        Paragraph(_text(f"產生：{created}，{report.created_by}"), NOTE),
        *(Paragraph(_text(warning), WARNING) for warning in content.warnings),
        Spacer(1, 6),
        Paragraph(_text(content.summary), BODY),
        Spacer(1, 8),
        _metrics(report, zone),
    ]
    for section in content.sections:
        story += _section(section, zone)

    def footer(canvas: Any, document: Any) -> None:
        canvas.saveState()
        canvas.setFont(FONT, 7.5)
        canvas.setFillColor(MUTED)
        canvas.drawString(MARGIN, 9 * mm, f"Sentinel AI　{report.title}")
        canvas.drawRightString(A4[0] - MARGIN, 9 * mm, f"第 {document.page} 頁")
        canvas.restoreState()

    output = io.BytesIO()
    SimpleDocTemplate(
        output,
        pagesize=A4,
        # Frame 內建 6 點的內距，扣除後內文與表格才會對齊
        leftMargin=MARGIN - 6,
        rightMargin=MARGIN - 6,
        topMargin=14 * mm,
        bottomMargin=17 * mm,
        title=report.title,
        author="Sentinel AI",
    ).build(story, onFirstPage=footer, onLaterPages=footer)
    return output.getvalue()
