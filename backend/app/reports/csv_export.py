"""CSV 匯出：各區段依序排列，以空白列分隔。"""

import csv
import io
from typing import Any
from zoneinfo import ZoneInfo

from app.reports.labels import format_value, local_time
from app.schemas.report import ReportColumn, ReportDocument, ValueType

_RAW = {ValueType.NUMBER, ValueType.BYTES, ValueType.PERCENT}
_UNITS = {ValueType.BYTES: "（位元組）", ValueType.PERCENT: "（%）"}


def _safe(text: str) -> str:
    """避免試算表把日誌中的文字當成公式執行。"""
    return f"'{text}" if text.startswith(("=", "+", "-", "@", "\t", "\r")) else text


def _cell(value: Any, kind: ValueType, zone: ZoneInfo) -> Any:
    if value is None:
        return ""
    if kind in _RAW:
        return value
    if kind is ValueType.TIME:
        return local_time(value, zone)
    return _safe(format_value(value, kind, zone))


def _header(column: ReportColumn) -> str:
    return column.label + _UNITS.get(column.type, "")


def render_csv(report: ReportDocument) -> bytes:
    content = report.content
    zone = ZoneInfo(content.timezone)
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerows(
        [
            ["報告", _safe(report.title)],
            ["起始時間", local_time(report.period_start, zone)],
            ["結束時間（不含）", local_time(report.period_end, zone)],
            ["時區", content.timezone],
            ["產生時間", local_time(report.created_at, zone)],
            ["產生者", _safe(report.created_by)],
            ["摘要", content.summary],
            *(["注意", warning] for warning in content.warnings),
            [],
            ["重點數字"],
            *([m.label + _UNITS.get(m.type, ""), m.value] for m in content.metrics),
        ]
    )
    for section in content.sections:
        writer.writerows([[], [section.title]])
        if section.note:
            writer.writerow([section.note])
        writer.writerow([_header(column) for column in section.columns])
        writer.writerows(
            [_cell(row.get(column.key), column.type, zone) for column in section.columns]
            for row in section.rows
        )
    # BOM 讓 Excel 以 UTF-8 開啟
    return output.getvalue().encode("utf-8-sig")
