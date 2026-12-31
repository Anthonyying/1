from datetime import UTC, datetime, timedelta
from uuid import uuid4

from app.detection import NormalizedLog

NOW = datetime(2026, 3, 16, 9, 0, tzinfo=UTC)
START = datetime(2026, 1, 1, tzinfo=UTC)
IP = "203.0.113.5"


def _log(seconds, **fields):
    defaults = {"source_type": "ssh", "outcome": "unknown", "message": "m", "raw": "r"}
    return NormalizedLog(
        id=uuid4(), occurred_at=NOW + timedelta(seconds=seconds), **defaults | fields
    )


def login(seconds, ok=False, user="root", ip=IP):
    outcome = "success" if ok else "failure"
    return _log(
        seconds, category="auth", action="login", outcome=outcome, source_ip=ip, username=user
    )


def request(seconds, path="/", status=200, ip=IP, **fields):
    return _log(
        seconds,
        category="web",
        action="http_request",
        source_ip=ip,
        http_path=path,
        http_status=status,
        **fields,
    )
