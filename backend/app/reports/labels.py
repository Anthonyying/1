"""將快照中的值轉為顯示文字。用語與前端的 src/lib/labels.ts 一致。"""

from datetime import datetime
from typing import Any
from zoneinfo import ZoneInfo

from app.core.enums import AlertStatus, Detector, EventType, ReportType, Severity
from app.schemas.report import ValueType

REPORT_TYPE = {
    ReportType.DAILY: "每日安全報告",
    ReportType.THREAT: "威脅分析報告",
    ReportType.ABNORMAL_LOGIN: "異常登入報告",
    ReportType.IP_RISK: "IP 風險分析",
}
SEVERITY = {
    Severity.CRITICAL: "嚴重",
    Severity.HIGH: "高",
    Severity.MEDIUM: "中",
    Severity.LOW: "低",
}
EVENT_TYPE = {
    EventType.BRUTE_FORCE: "暴力破解",
    EventType.ANOMALOUS_LOGIN: "異常登入",
    EventType.SUSPICIOUS_IP: "可疑 IP",
    EventType.REQUEST_FLOOD: "大量請求",
    EventType.TRAFFIC_ANOMALY: "異常流量",
    EventType.BEHAVIOR_ANOMALY: "異常行為",
}
DETECTOR = {Detector.RULE: "規則", Detector.ML: "機器學習", Detector.HYBRID: "規則與機器學習"}
ALERT_STATUS = {
    AlertStatus.OPEN: "待處理",
    AlertStatus.INVESTIGATING: "調查中",
    AlertStatus.RESOLVED: "已解決",
    AlertStatus.CLOSED: "已關閉",
}
_ENUMS: dict[ValueType, dict[Any, str]] = {
    ValueType.SEVERITY: SEVERITY,
    ValueType.EVENT_TYPE: EVENT_TYPE,
    ValueType.DETECTOR: DETECTOR,
    ValueType.ALERT_STATUS: ALERT_STATUS,
}


def local_time(value: str | datetime, zone: ZoneInfo) -> str:
    moment = datetime.fromisoformat(value) if isinstance(value, str) else value
    return f"{moment.astimezone(zone):%Y-%m-%d %H:%M:%S}"


def format_bytes(value: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024:
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} TB"


def format_value(value: Any, kind: ValueType, zone: ZoneInfo) -> str:
    """供閱讀的文字，空值顯示為「無」。"""
    if value is None or value == "":
        return "無"
    if kind in _ENUMS:
        return _ENUMS[kind].get(value, str(value))
    match kind:
        case ValueType.TIME:
            return local_time(value, zone)[:16]
        case ValueType.NUMBER:
            return f"{value:,}"
        case ValueType.BYTES:
            return format_bytes(value)
        case ValueType.PERCENT:
            return f"{value}%"
    return str(value)
