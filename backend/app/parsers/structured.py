"""CSV、JSON 與 Windows 安全事件的匯入。

generic 與 windows 都接受 JSON 陣列、一行一個 JSON 物件（NDJSON）以及含標題列的 CSV，
依內容自動判斷格式。
"""

from __future__ import annotations

import csv
import io
import json
import re
from collections.abc import Callable, Iterator, Mapping
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from app.detection.types import NormalizedLog, ParseError

from .base import ParseContext, Record, register
from .cleaning import (
    MAX_LINE_LENGTH,
    clean_json,
    clean_line,
    clean_text,
    normalize_ip,
    parse_iso,
    to_int,
)
from .web import request_fields

type _Row = Mapping[str, Any]

# --- 讀取列 ---


def _reject_constant(name: str) -> None:
    raise ValueError(f"JSON 不允許 {name}")


def _load(text: str) -> Any:
    # jsonb 不接受 NaN 與 Infinity，但 Python 預設會接受。
    return clean_json(json.loads(text, parse_constant=_reject_constant))


def _json_rows(text: str) -> Iterator[tuple[int, Any]]:
    try:
        document = _load(text)
    except (ValueError, RecursionError):
        if text.startswith("["):
            yield 1, ValueError("JSON 陣列格式錯誤")
            return
        for number, line in enumerate(text.split("\n"), 1):
            if line.strip():
                try:
                    yield number, _load(line)
                except (ValueError, RecursionError):
                    yield number, ValueError("不是有效的 JSON")
        return
    # 陣列元素沒有行號，以第幾筆代替。
    yield from enumerate(document if isinstance(document, list) else [document], 1)


def _csv_rows(text: str) -> Iterator[tuple[int, Any]]:
    reader = csv.reader(io.StringIO(text, newline=""))
    header: list[str] | None = None
    while True:
        try:
            row = next(reader)
        except StopIteration:
            return
        except csv.Error:
            yield reader.line_num, ValueError("CSV 格式錯誤")
            continue
        if not any(cell.strip() for cell in row):
            continue
        if header is None:
            header = [cell.strip() for cell in row]
        elif len(row) != len(header):
            yield reader.line_num, ValueError(f"欄位數為 {len(row)}，應為 {len(header)}")
        else:
            yield reader.line_num, dict(zip(header, row, strict=True))


def _parse_rows(
    text: str, context: ParseContext, build: Callable[[_Row, ParseContext], dict[str, Any]]
) -> Iterator[Record]:
    text = text.strip()
    rows = _json_rows(text) if text.startswith(("[", "{")) else _csv_rows(text)
    for number, row in rows:
        try:
            if isinstance(row, ValueError):
                raise row
            if not isinstance(row, dict):
                raise ValueError("每筆紀錄必須是 JSON 物件")
            raw = json.dumps(row, ensure_ascii=False)
            if len(raw) > MAX_LINE_LENGTH:
                raise ValueError("單筆紀錄超過 64 KB")
            yield NormalizedLog(
                id=uuid4(),
                source_type=context.source_type,
                raw=clean_line(raw),
                **build(row, context),
            )
        except (ValueError, OverflowError, OSError) as error:
            yield ParseError(number, str(error))


def _time(value: Any, context: ParseContext) -> datetime:
    text = str(value if value is not None else "").strip()
    if not text:
        raise ValueError("缺少時間欄位")
    if re.fullmatch(r"\d{9,10}(?:\.\d+)?", text):
        return datetime.fromtimestamp(float(text), UTC)
    if re.fullmatch(r"\d{13}", text):
        return datetime.fromtimestamp(int(text) / 1000, UTC)
    try:
        return parse_iso(text, context.tz)
    except ValueError:
        raise ValueError(f"無法解析時間：{text[:50]!r}") from None


# --- 一般 CSV 與 JSON ---

_ALIASES: dict[str, tuple[str, ...]] = {
    "time": ("occurred_at", "timestamp", "@timestamp", "time", "datetime", "date"),
    "source_ip": ("source_ip", "src_ip", "client_ip", "remote_addr", "ip"),
    "dest_ip": ("dest_ip", "dst_ip", "destination_ip"),
    "dest_port": ("dest_port", "dst_port", "destination_port"),
    "user": ("username", "user", "account", "user_name"),
    "host": ("hostname", "host", "server"),
    "message": ("message", "msg", "description"),
    "category": ("category",),
    "action": ("action", "event_type", "event"),
    "outcome": ("outcome", "result"),
    "method": ("http_method", "method"),
    "path": ("http_path", "path", "url", "uri", "request_uri"),
    "status": ("http_status", "status_code", "status"),
    "bytes_in": ("bytes_in", "bytes_received"),
    "bytes_out": ("bytes_out", "bytes_sent", "body_bytes_sent", "bytes", "size"),
    "agent": ("user_agent", "http_user_agent"),
    "process": ("process", "program"),
    "event_code": ("event_code", "event_id"),
}
_KNOWN = {alias for names in _ALIASES.values() for alias in names}
_CATEGORIES = {"auth", "web", "system", "network", "process", "other"}

type _Kind = tuple[str, str, str]
_FAILED: _Kind = ("auth", "login", "failure")
_SUCCEEDED: _Kind = ("auth", "login", "success")
# 常見的動作名稱。只寫 login 而沒有 outcome 時，成敗視為不明。
_ACTIONS: dict[str, _Kind] = {
    **dict.fromkeys(("login_failure", "login_failed", "failed_login", "auth_failure"), _FAILED),
    **dict.fromkeys(("login_success", "login_succeeded", "auth_success"), _SUCCEEDED),
    "login": ("auth", "login", "unknown"),
    "logout": ("auth", "logout", "unknown"),
}


def _label(value: Any) -> str:
    return clean_line(str(value or "")).lower().replace(" ", "_")[:100]


def _build_generic(row: _Row, context: ParseContext) -> dict[str, Any]:
    row = {str(key).strip().lower(): value for key, value in row.items()}

    def pick(name: str) -> Any:
        return next((row[key] for key in _ALIASES[name] if row.get(key) not in (None, "")), None)

    fields: dict[str, Any] = {
        "category": "other",
        "action": "event",
        "outcome": "unknown",
        "bytes_out": to_int(pick("bytes_out")),
        "attributes": {},
    }
    if (path := pick("path")) is not None:
        method = clean_line(str(pick("method") or "")).upper()
        status = to_int(pick("status"), 999)
        target = clean_line(str(path))
        fields |= request_fields(method, target, status, fields["bytes_out"], pick("agent"))
    # 有些匯出檔把動作寫在 category 欄位。
    category, action, outcome = (_label(pick(name)) for name in ("category", "action", "outcome"))
    if known := _ACTIONS.get(action) or _ACTIONS.get(category):
        fields["category"], fields["action"], fields["outcome"] = known
    elif action:
        fields["action"] = action
    if category in _CATEGORIES:
        fields["category"] = category
    if outcome in {"success", "failure"}:
        fields["outcome"] = outcome
    message = clean_line(str(pick("message") or "")) or fields.get("message") or fields["action"]
    return fields | {
        "occurred_at": _time(pick("time"), context),
        "message": message,
        "source_ip": normalize_ip(pick("source_ip")),
        "dest_ip": normalize_ip(pick("dest_ip")),
        "dest_port": to_int(pick("dest_port"), 65_535),
        "username": clean_text(pick("user")),
        "hostname": clean_text(pick("host")),
        "bytes_in": to_int(pick("bytes_in")),
        "process": clean_text(pick("process")),
        "event_code": clean_text(pick("event_code")),
        "attributes": fields["attributes"] | {k: v for k, v in row.items() if k not in _KNOWN},
    }


@register("generic")
def parse_generic(text: str, context: ParseContext) -> Iterator[Record]:
    return _parse_rows(text, context, _build_generic)


# --- Windows 安全事件 ---

_WINDOWS_EVENTS: dict[int, tuple[str, str, str, str]] = {
    4624: (*_SUCCEEDED, "帳號登入成功"),
    4625: (*_FAILED, "帳號登入失敗"),
    4634: ("auth", "logout", "success", "帳號登出"),
    4647: ("auth", "logout", "success", "使用者主動登出"),
    4672: ("auth", "privilege", "success", "登入時取得特殊權限"),
    4688: ("process", "process_start", "success", "建立新處理程序"),
    4720: ("auth", "account_change", "success", "建立使用者帳號"),
    4726: ("auth", "account_change", "success", "刪除使用者帳號"),
    4732: ("auth", "account_change", "success", "成員加入本機群組"),
    4740: ("auth", "account_change", "success", "帳號遭鎖定"),
    1102: ("system", "audit_log_cleared", "success", "稽核日誌遭清除"),
}
_UNKNOWN_EVENT = ("system", "event", "unknown", "Windows 事件")
# 服務與批次登入由系統自動產生。以不同的 action 區分，才不會混入使用者的登入基準。
_NON_HUMAN_LOGON_TYPES = {"0", "4", "5"}


def _build_windows(row: _Row, context: ParseContext) -> dict[str, Any]:
    nested = row.get("EventData")
    data = {**row, **nested} if isinstance(nested, dict) else row
    event_id = to_int(row.get("EventID", row.get("Id")))
    if not event_id:
        raise ValueError("缺少 EventID")
    time = row.get("TimeCreated", row.get("@timestamp"))
    if isinstance(time, dict):
        time = time.get("SystemTime")
    # Windows PowerShell 5 的 ConvertTo-Json 會輸出 /Date(毫秒)/。
    if match := re.fullmatch(r"/Date\((\d+)\)/", str(time)):
        time = match[1]
    category, action, outcome, message = _WINDOWS_EVENTS.get(event_id, _UNKNOWN_EVENT)
    logon_type = clean_text(data.get("LogonType"))
    if event_id == 4624 and logon_type in _NON_HUMAN_LOGON_TYPES:
        action = "service_logon"
    return {
        "occurred_at": _time(time, context),
        "category": category,
        "action": action,
        "outcome": outcome,
        "message": f"{message}（{event_id}）",
        "hostname": clean_text(row.get("Computer", row.get("MachineName"))),
        "source_ip": normalize_ip(data.get("IpAddress")),
        "username": clean_text(data.get("TargetUserName", data.get("SubjectUserName"))),
        "process": clean_text(data.get("NewProcessName")),
        "event_code": str(event_id),
        "attributes": {"logon_type": logon_type} if logon_type else {},
    }


@register("windows")
def parse_windows(text: str, context: ParseContext) -> Iterator[Record]:
    return _parse_rows(text, context, _build_windows)
