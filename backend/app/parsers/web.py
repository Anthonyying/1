"""Nginx 與 Apache 的 common / combined 存取日誌。"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any
from uuid import uuid4

from app.detection.types import NormalizedLog

from .base import ParseContext, by_line, register
from .cleaning import clean_text, normalize_ip, to_int

_QUOTED = r'"(?P<{}>(?:[^"\\]|\\.)*)"'
_LINE = re.compile(
    r"(?P<ip>\S+) \S+ (?P<user>[^\[]{1,256}?) \[(?P<time>[^\]]+)\] "
    + _QUOTED.format("request")
    + r" (?P<status>\d{3}) (?P<size>\d+|-)"
    + r"(?: " + _QUOTED.format("referer") + " " + _QUOTED.format("agent") + r")?.*"
)  # fmt: skip
_REQUEST = re.compile(r"(?P<method>[A-Z]{2,20}) (?P<target>\S.*?)(?: HTTP/[\d.]+)?")
_LOGIN_PATH = re.compile(r"/(?:log-?in|sign-?in|auth(?:/token)?|sessions?|wp-login\.php)/?$", re.I)


def request_fields(
    method: str, target: str, status: int | None, bytes_out: int | None, agent: Any
) -> dict[str, Any]:
    """分類一筆網站請求。存取日誌、CSV 與 JSON 共用，確保判斷一致。"""
    path, _, query = target.partition("?")
    category, action = "web", "http_request"
    # 推測值：對登入網址 POST 並得到 401 視為登入失敗。200/302 無法判斷成敗，不推論為成功。
    if method == "POST" and status == 401 and _LOGIN_PATH.search(path):
        category, action = "auth", "login"
    return {
        "category": category,
        "action": action,
        "outcome": "unknown" if status is None else "success" if status < 400 else "failure",
        "message": f"{method or '無效請求'} {target} {status or '-'}",
        "http_method": method or None,
        "http_path": path,
        "http_status": status,
        "user_agent": clean_text(agent),
        "bytes_out": bytes_out,
        "attributes": {"query": query} if query else {},
    }


def _parse_line(line: str, context: ParseContext) -> list[NormalizedLog]:
    match = _LINE.fullmatch(line)
    if match is None:
        raise ValueError("不是有效的 common/combined 存取日誌")
    try:
        occurred_at = datetime.strptime(match["time"], "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        raise ValueError("無法解析時間") from None
    # 例如對 HTTP 連接埠送出 TLS 握手時，request 不是合法的 HTTP 請求。
    request = _REQUEST.fullmatch(match["request"])
    fields = request_fields(
        request["method"] if request else "",
        request["target"] if request else match["request"],
        int(match["status"]),
        to_int(match["size"]) or 0,
        match["agent"],
    )
    return [
        NormalizedLog(
            id=uuid4(),
            occurred_at=occurred_at,
            source_type=context.source_type,
            raw=line,
            source_ip=normalize_ip(match["ip"]),
            username=clean_text(match["user"]),
            **fields,
        )
    ]


parse_web = register("web")(by_line(_parse_line))
