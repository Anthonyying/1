"""Linux syslog 與 SSH 登入紀錄。

兩種來源共用同一個解析器：auth.log 會混合 sshd、sudo 等程式，全部保留才不會遺失資料。
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any
from uuid import uuid4

from app.detection.types import NormalizedLog

from .base import ParseContext, by_line, register
from .cleaning import clean_text, normalize_ip, parse_iso, parse_syslog_time

_HEADER = re.compile(
    r"(?:<\d{1,3}>)?"
    r"(?P<time>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\S+)\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<program>[^\s:\[]+)(?:\[\d+\])?:\s*(?P<message>.*)"
)

# 使用者名稱由連線者控制，可能含有「from 1.2.3.4 port 22」來偽造來源 IP。
# 因此使用者名稱採貪婪比對，並固定以行尾的 from … port … 為真正來源。
_TAIL = r" from (?P<ip>\S+) port (?P<port>\d{1,5})"
_AUTH = re.compile(
    r"(?P<result>Accepted|Failed) (?P<method>\S+) for (?P<invalid>invalid user )?"
    r"(?P<user>.*)" + _TAIL + r"(?: ssh2)?(?:: .*)?"
)
_INVALID_USER = re.compile(r"Invalid user (?P<user>.*)" + _TAIL)
_DISCONNECT = re.compile(
    r"Disconnected from (?:(?:authenticating |invalid )?user (?P<user>.*) )?"
    r"(?P<ip>\S+) port (?P<port>\d{1,5})(?P<preauth> \[preauth\])?"
)
_CONNECTION = re.compile(
    r"(?:Connection (?:from|closed by|reset by)|Received disconnect from) "
    r"(?:(?:authenticating|invalid) user (?P<user>.*) )?(?P<ip>\S+) port (?P<port>\d{1,5}).*"
)
_REPEATED = re.compile(r"message repeated (?P<count>\d{1,9}) times: \[ ?(?P<message>.*?)\]?")
_MAX_REPEAT = 1000
_SUDO_USER = re.compile(r"(?P<user>\S+) : ")

_SSH_PROGRAMS = {"sshd", "sshd-session", "sshd-auth"}
_PRIVILEGE_PROGRAMS = {"sudo", "su", "pkexec"}
_ACCOUNT_PROGRAMS = {"useradd", "userdel", "usermod", "groupadd", "passwd", "chage"}


def _timestamp(value: str, context: ParseContext) -> datetime:
    if value[0].isdigit():
        return parse_iso(value, context.tz)
    return parse_syslog_time(re.sub(r"\s+", " ", value), context.tz, context.now)


def _ssh_fields(message: str) -> dict[str, Any]:
    attributes: dict[str, Any] = {}
    outcome = "unknown"
    if match := _AUTH.fullmatch(message):
        category, action = "auth", "login"
        outcome = "success" if match["result"] == "Accepted" else "failure"
        attributes["auth_method"] = match["method"]
        attributes["invalid_user"] = match["invalid"] is not None
    elif match := _INVALID_USER.fullmatch(message):
        # 後面通常還有一行 Failed password；不算登入失敗，以免同一次嘗試計算兩次。
        category, action = "auth", "invalid_user"
    elif match := _DISCONNECT.fullmatch(message):
        category, action = ("network", "disconnect") if match["preauth"] else ("auth", "logout")
    elif match := _CONNECTION.fullmatch(message):
        category, action = "network", "connection"
    else:
        return {}
    return {
        "category": category,
        "action": action,
        "outcome": outcome,
        "source_ip": normalize_ip(match["ip"]),
        "username": clean_text(match["user"]),
        "attributes": attributes | {"source_port": int(match["port"])},
    }


def _fields(program: str, message: str) -> dict[str, Any]:
    if program in _SSH_PROGRAMS:
        return _ssh_fields(message)
    if program in _PRIVILEGE_PROGRAMS:
        user = _SUDO_USER.match(message) if program == "sudo" else None
        return {
            "category": "auth",
            "action": "privilege",
            "username": clean_text(user["user"]) if user else None,
        }
    if program in _ACCOUNT_PROGRAMS:
        return {"category": "auth", "action": "account_change"}
    return {}


def _parse_line(line: str, context: ParseContext) -> list[NormalizedLog]:
    header = _HEADER.fullmatch(line)
    if header is None:
        raise ValueError("不是有效的 syslog 格式")
    program = header["program"].rsplit("/", 1)[-1]
    message, count = header["message"], 1
    if repeated := _REPEATED.fullmatch(message):
        # rsyslog 會把重複訊息壓縮成一行，展開後失敗次數才正確。
        message, count = repeated["message"], min(int(repeated["count"]), _MAX_REPEAT)
    fields: dict[str, Any] = {
        "occurred_at": _timestamp(header["time"], context),
        "source_type": context.source_type,
        "category": "system",
        "action": "message",
        "outcome": "unknown",
        "message": message,
        "raw": line,
        "hostname": header["host"],
        "process": program,
    } | _fields(program, message)
    return [NormalizedLog(id=uuid4(), **fields) for _ in range(count)]


parse_syslog = register("ssh", "linux_syslog")(by_line(_parse_line))
