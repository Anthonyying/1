"""把查詢結果組成四種報告的內容。純函式，不存取資料庫。"""

from collections.abc import Iterable
from datetime import datetime, timedelta
from typing import Any
from zoneinfo import ZoneInfo

from app.core.enums import ReportType, Severity
from app.reports.labels import EVENT_TYPE, REPORT_TYPE, SEVERITY
from app.schemas.report import ReportColumn, ReportMetric, ReportSection, ValueType

Rows = list[dict[str, Any]]
# 日誌可能帶有極長的帳號或路徑，快照不需要保存全文
MAX_TEXT = 500

T = ValueType


def title_for(kind: ReportType, start: datetime, end: datetime, zone: ZoneInfo) -> str:
    first = start.astimezone(zone).date()
    last = (end - timedelta(microseconds=1)).astimezone(zone).date()
    period = f"{first}" if first == last else f"{first} 至 {last}"
    return f"{REPORT_TYPE[kind]} {period}"


def columns(*specs: tuple[str, str] | tuple[str, str, ValueType]) -> list[ReportColumn]:
    return [
        ReportColumn(key=spec[0], label=spec[1], type=spec[2] if len(spec) == 3 else T.TEXT)
        for spec in specs
    ]


def section(
    title: str, cols: list[ReportColumn], rows: Rows, *, note: str | None = None, chart: Any = None
) -> ReportSection:
    """只保留欄位定義中的值，並把時間轉為 ISO 8601。"""

    def clean(value: Any) -> Any:
        if isinstance(value, datetime):
            return value.isoformat()
        if isinstance(value, str) and len(value) > MAX_TEXT:
            return value[:MAX_TEXT] + "…"
        return value

    return ReportSection(
        title=title,
        note=note,
        chart=chart,
        columns=cols,
        rows=[{col.key: clean(row.get(col.key)) for col in cols} for row in rows],
    )


def shown_of(total: int, shown: int, order: str) -> str | None:
    return f"共 {total:,} 個，只列出{order}的 {shown:,} 個。" if total > shown else None


def compare(current: int, previous: int) -> str:
    if previous == 0:
        return "前一段相同長度的期間沒有事件" if current else "與前一段相同長度的期間一樣"
    change = round((current - previous) / previous * 100)
    if change == 0:
        return "數量與前一段相同長度的期間相近"
    return f"比前一段相同長度的期間{'多' if change > 0 else '少'} {abs(change)}%"


def overview(summary: dict[str, Any]) -> str:
    total = summary["total_events"]
    if total == 0:
        return "這段期間沒有偵測到安全事件。"
    serious = summary["by_severity"]["critical"] + summary["by_severity"]["high"]
    return (
        f"這段期間偵測到 {total:,} 個安全事件，其中 {serious:,} 個屬於嚴重或高風險，"
        f"{compare(total, summary['previous_events'])}。"
    )


def severity_metrics(summary: dict[str, Any]) -> list[ReportMetric]:
    levels = (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW)
    return [
        ReportMetric(label="安全事件", value=summary["total_events"]),
        *(
            ReportMetric(label=f"{SEVERITY[level]}風險", value=summary["by_severity"][level])
            for level in levels
        ),
    ]


def by_day(points: Rows) -> Rows:
    """超過兩天的每小時資料改為每日合計，否則報告中的圖表過密。"""
    if len(points) < 2 or points[1]["ts"] - points[0]["ts"] != timedelta(hours=1):
        return points
    if len(points) <= 48:
        return points
    days = [points[n : n + 24] for n in range(0, len(points), 24)]
    return [
        {"ts": day[0]["ts"]} | {key: sum(p[key] for p in day) for key in day[0] if key != "ts"}
        for day in days
    ]


def trend_section(title: str, cols: list[ReportColumn], points: Rows, chart: str) -> ReportSection:
    points = by_day(points)
    note = None
    if len(points) > 1:
        step = points[1]["ts"] - points[0]["ts"]
        note = {timedelta(days=1): "每日合計", timedelta(hours=1): "每小時合計"}.get(
            step, "每 5 分鐘合計"
        )
    return section(title, cols, points, note=note, chart=chart)


def severity_trend_section(rows: Rows) -> ReportSection:
    levels = (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW)
    return trend_section(
        "事件趨勢",
        columns(("ts", "時間", T.TIME), *((x.value, SEVERITY[x], T.NUMBER) for x in levels)),
        rows,
        chart="stacked",
    )


def login_trend_section(rows: Rows) -> ReportSection:
    return trend_section(
        "登入趨勢",
        columns(
            ("ts", "時間", T.TIME),
            ("failure", "登入失敗", T.NUMBER),
            ("success", "登入成功", T.NUMBER),
            ("anomalous", "異常登入", T.NUMBER),
        ),
        rows,
        chart="line",
    )


def traffic_section(rows: Rows) -> ReportSection:
    return trend_section(
        "網路流量",
        columns(
            ("ts", "時間", T.TIME), ("bytes_in", "流入", T.BYTES), ("bytes_out", "流出", T.BYTES)
        ),
        rows,
        chart="line",
    )


def threat_type_section(rows: Rows) -> ReportSection:
    return section(
        "威脅類型",
        columns(
            ("event_type", "類型", T.EVENT_TYPE),
            ("count", "事件數", T.NUMBER),
            ("serious", "嚴重與高風險", T.NUMBER),
            ("max_score", "最高分數", T.NUMBER),
            ("sources", "來源 IP 數", T.NUMBER),
            ("last_seen", "最後發生", T.TIME),
        ),
        rows,
    )


def rule_section(rows: Rows) -> ReportSection:
    return section(
        "偵測規則",
        columns(
            ("rule_id", "規則"),
            ("event_type", "類型", T.EVENT_TYPE),
            ("detector", "偵測方式", T.DETECTOR),
            ("mitre_technique", "MITRE ATT&CK"),
            ("count", "事件數", T.NUMBER),
            ("max_score", "最高分數", T.NUMBER),
        ),
        rows,
    )


def event_section(title: str, rows: Rows, total: int, *, reasons: bool = False) -> ReportSection:
    return section(
        title,
        columns(
            ("severity", "等級", T.SEVERITY),
            ("risk_score", "分數", T.NUMBER),
            ("title", "事件"),
            *([("reasons", "判斷依據")] if reasons else [("event_type", "類型", T.EVENT_TYPE)]),
            ("source_ip", "來源 IP"),
            ("username", "帳號"),
            ("last_seen", "最後發生", T.TIME),
            ("status", "警報狀態", T.ALERT_STATUS),
        ),
        rows,
        note=shown_of(total, len(rows), "風險最高"),
    )


def failed_login_section(title: str, entity: str, others: str, rows: Rows) -> ReportSection:
    return section(
        title,
        columns(
            ("entity", entity),
            ("failures", "失敗次數", T.NUMBER),
            ("successes", "成功次數", T.NUMBER),
            ("others", others, T.NUMBER),
            ("last_seen", "最後登入", T.TIME),
        ),
        rows,
    )


def ip_section(rows: Rows, total: int) -> ReportSection:
    rows = [
        row | {"types": "、".join(EVENT_TYPE.get(x, x) for x in row["event_types"])} for row in rows
    ]
    return section(
        "來源 IP 風險排名",
        columns(
            ("source_ip", "來源 IP"),
            ("score", "風險分數", T.NUMBER),
            ("events", "事件數", T.NUMBER),
            ("max_score", "最高事件分數", T.NUMBER),
            ("types", "威脅類型"),
            ("failed_logins", "登入失敗", T.NUMBER),
            ("requests", "網站請求", T.NUMBER),
            ("bytes_out", "流出", T.BYTES),
            ("last_seen", "最後發生", T.TIME),
        ),
        rows,
        note="分數以期間結束時計算，納入先前 7 天的事件，越舊的事件影響越小。"
        + (shown_of(total, len(rows), "風險最高") or ""),
    )


def advice_section(advice: Iterable[tuple[str, Iterable[str]]]) -> ReportSection:
    """advice 為 (事件類型, 建議步驟)。"""
    return section(
        "處置建議",
        columns(("event_type", "類型", T.EVENT_TYPE), ("steps", "建議步驟")),
        [
            {"event_type": kind, "steps": "\n".join(f"{n}. {s}" for n, s in enumerate(steps, 1))}
            for kind, steps in advice
        ],
        note="依威脅類型提供的一般建議，請先核對證據再採取行動。",
    )
