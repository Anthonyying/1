"""Dashboard statistics, aggregated in PostgreSQL from stored logs, events and alerts."""

from datetime import UTC, datetime, timedelta
from typing import Any, get_args

from sqlalchemy import ColumnElement, case, func, select
from sqlalchemy.orm import Session

from app.ai.schemas import Severity
from app.models import Alert, LogEntry, SecurityEvent

UNRESOLVED = ("open", "investigating")
TIMELINE_LIMIT = 500


def bucket_minutes(hours: int) -> int:
    """A bucket size that keeps a trend at roughly 12 to 60 points."""
    for limit, minutes in ((2, 5), (12, 15), (48, 60), (24 * 14, 360)):
        if hours <= limit:
            return minutes
    return 1440


def _window(hours: int, now: datetime | None) -> tuple[datetime, datetime]:
    end = (now or datetime.now(UTC)).replace(second=0, microsecond=0) + timedelta(minutes=1)
    return end - timedelta(hours=hours), end


def summary(db: Session, hours: int, now: datetime | None = None) -> dict[str, Any]:
    start, end = _window(hours, now)
    genuine = Alert.is_false_positive.is_(False)
    current = (Alert.created_at >= start) & (Alert.created_at < end)
    rows = db.execute(select(Alert.severity, func.count()).where(genuine, current).group_by(Alert.severity)).all()
    by_severity = dict.fromkeys(get_args(Severity), 0) | {severity: count for severity, count in rows}
    previous = db.scalar(
        select(func.count()).where(
            genuine, Alert.created_at >= start - timedelta(hours=hours), Alert.created_at < start
        )
    )
    # Unresolved work is counted regardless of age: an old open alert still needs someone.
    unresolved, critical = db.execute(
        select(func.count(), func.count(case((Alert.severity == "critical", 1)))).where(
            genuine, Alert.status.in_(UNRESOLVED)
        )
    ).one()
    logs = db.scalar(
        select(func.count()).select_from(LogEntry).where(LogEntry.occurred_at >= start, LogEntry.occurred_at < end)
    )
    return {
        "hours": hours,
        "alerts_total": sum(by_severity.values()),
        "previous_total": previous or 0,
        "unresolved_total": unresolved,
        "unresolved_critical": critical,
        "by_severity": by_severity,
        "logs_total": logs or 0,
        "generated_at": datetime.now(UTC),
    }


def _log_trend(
    db: Session,
    hours: int,
    now: datetime | None,
    columns: dict[str, ColumnElement[bool]],
    only: ColumnElement[bool] | None = None,
) -> dict[str, Any]:
    start, end = _window(hours, now)
    minutes = bucket_minutes(hours)
    step = timedelta(minutes=minutes)
    bucket = func.date_bin(step, LogEntry.occurred_at, start).label("bucket")
    query = (
        select(bucket, *(func.count(case((condition, 1))) for condition in columns.values()))
        .where(LogEntry.occurred_at >= start, LogEntry.occurred_at < end)
        .group_by(bucket)
    )
    if only is not None:
        query = query.where(only)
    found = {row[0]: row[1:] for row in db.execute(query)}
    points = []
    time = start
    while time < end:
        counts = found.get(time, (0,) * len(columns))
        points.append({"time": time, **dict(zip(columns, counts, strict=True))})
        time += step
    return {"bucket_minutes": minutes, "points": points}


def traffic_trend(db: Session, hours: int, now: datetime | None = None) -> dict[str, Any]:
    web = LogEntry.category == "web"
    return _log_trend(db, hours, now, {"web_requests": web, "other_logs": ~web})


def login_trend(db: Session, hours: int, now: datetime | None = None) -> dict[str, Any]:
    return _log_trend(
        db,
        hours,
        now,
        {"failed": LogEntry.outcome == "failure", "succeeded": LogEntry.outcome == "success"},
        only=LogEntry.action == "login",
    )


def threat_types(db: Session, hours: int, now: datetime | None = None) -> list[dict[str, Any]]:
    start, end = _window(hours, now)
    count = func.count().label("count")
    rows = db.execute(
        select(SecurityEvent.event_type, count)
        .join(Alert, Alert.event_id == SecurityEvent.id)
        .where(Alert.is_false_positive.is_(False), Alert.created_at >= start, Alert.created_at < end)
        .group_by(SecurityEvent.event_type)
        .order_by(count.desc(), SecurityEvent.event_type)
    )
    return [{"alert_type": kind, "count": total} for kind, total in rows]


def timeline(db: Session, hours: int, now: datetime | None = None) -> dict[str, Any]:
    start, end = _window(hours, now)
    inside = (Alert.is_false_positive.is_(False), Alert.created_at >= start, Alert.created_at < end)
    rows = db.execute(
        select(Alert, SecurityEvent)
        .join(SecurityEvent, Alert.event_id == SecurityEvent.id)
        .where(*inside)
        .order_by(Alert.created_at.desc())
        .limit(TIMELINE_LIMIT)
    ).all()
    return {
        "start": start,
        "end": end,
        "total": db.scalar(select(func.count()).select_from(Alert).where(*inside)) or 0,
        "items": [
            {
                "alert_id": str(alert.id),
                "title": alert.title,
                "alert_type": event.event_type,
                "severity": alert.severity,
                "status": alert.status,
                "source_ip": str(event.source_ip) if event.source_ip else None,
                "occurred_at": alert.created_at,
            }
            for alert, event in rows
        ],
    }
