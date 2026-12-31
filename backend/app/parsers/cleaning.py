"""解析器共用的清洗函式。"""

from __future__ import annotations

import ipaddress
import re
from datetime import UTC, datetime, timedelta, tzinfo
from typing import Any

MAX_RAW_LENGTH = 16_384
MAX_LINE_LENGTH = 65_536
"""超過此長度的行視為無法解析，見 docs/security.md。"""
_MAX_BIGINT = 2**63 - 1

_ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f\u2028\u2029]")
# PostgreSQL 的 text 與 jsonb 不接受 NUL，UTF-8 也無法編碼單獨的代理字元。
_UNSTORABLE = re.compile(r"[\x00\ud800-\udfff]")


def decode(content: bytes) -> str:
    """UTF-8（含 BOM），或有 BOM 的 UTF-16。無效位元組以替代字元取代。"""
    is_utf16 = content.startswith((b"\xff\xfe", b"\xfe\xff"))
    text = content.decode("utf-16" if is_utf16 else "utf-8", errors="replace")
    return _UNSTORABLE.sub("", text.removeprefix("\ufeff"))


def clean_line(text: str) -> str:
    """移除 ANSI 色碼與控制字元並限制長度，避免污染終端機與資料庫。"""
    return _CONTROL.sub("", _ANSI.sub("", text)).strip()[:MAX_RAW_LENGTH]


def clean_json(value: Any) -> Any:
    """JSON 可用 \\u0000 或 \\ud800 帶入無法寫入資料庫的字元，需逐層移除。"""
    if isinstance(value, str):
        return _UNSTORABLE.sub("", value)
    if isinstance(value, list):
        return [clean_json(item) for item in value]
    if isinstance(value, dict):
        return {clean_json(key): clean_json(item) for key, item in value.items()}
    return value


def clean_text(value: Any) -> str | None:
    """空值與日誌慣用的「-」視為沒有資料。"""
    if value is None:
        return None
    text = clean_line(str(value))[:1024]
    return None if text in {"", "-"} else text


def normalize_ip(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        address = ipaddress.ip_address(value.strip().strip("[]").partition("%")[0])
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    return str(address)


def to_int(value: Any, maximum: int = _MAX_BIGINT) -> int | None:
    """超出資料庫欄位範圍的數字視為無效。"""
    try:
        number = int(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return number if 0 <= number <= maximum else None


def parse_iso(value: str, tz: tzinfo) -> datetime:
    parsed = datetime.fromisoformat(value.strip())
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=tz)
    return parsed.astimezone(UTC)


def parse_syslog_time(value: str, tz: tzinfo, now: datetime) -> datetime:
    """傳統 syslog 沒有年份，取不晚於 now 加一天的最近一年。"""
    latest = now + timedelta(days=1)
    for year in range(latest.astimezone(tz).year, latest.year - 9, -1):
        try:
            parsed = datetime.strptime(f"{year} {value}", "%Y %b %d %H:%M:%S")
        except ValueError:
            continue  # 2 月 29 日只存在於閏年
        candidate = parsed.replace(tzinfo=tz).astimezone(UTC)
        if candidate <= latest:
            return candidate
    raise ValueError("無法解析時間")
