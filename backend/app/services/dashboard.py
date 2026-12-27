"""Dashboard statistics, aggregated in PostgreSQL from stored logs, events and alerts."""

from datetime import datetime, timedelta
from typing import Any, get_args

from sqlalchemy import ColumnElement, and_, case, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.ai.schemas import Severity
from app.models import Alert, LogEntry, SecurityEvent

UNRESOLVED = ("open", "investigating")

# A false positive no longer counts as a threat; an event too minor for an alert still does.
_GENUINE = or_(Alert.id.is_(None), Alert.is_false_positive.is_(False))


def _events_between(start: datetime, end: datetime) -> ColumnElement[bool]:
    return and_(SecurityEvent.last_seen >= start, SecurityEvent.last_seen < end, _GENUINE)


def _interval(start: datetime, end: datetime) -> tuple[str, timedelta]:
    if end - start <= timedelta(hours=6):
        return "5m", timedelta(minutes=5)
    if end - start <= timedelta(days=7):
        return "1h", timedelta(hours=1)
    return "1d", timedelta(days=1)


async def summary(db: AsyncSession, start: datetime, end: datetime) -> dict[str, Any]:
    rows = await db.execute(
        select(SecurityEvent.severity, func.count())
        .outerjoin(Alert, Alert.event_id == SecurityEvent.id)
        .where(_events_between(start, end))
        .group_by(SecurityEvent.severity)
    )
    by_severity = dict.fromkeys(get_args(Severity), 0) | {
        severity: count for severity, count in rows
    }
    previous = await db.scalar(
        select(func.count(SecurityEvent.id))
        .outerjoin(Alert, Alert.event_id == SecurityEvent.id)
        .where(_events_between(start - (end - start), start))
    )
    # Unresolved work is counted regardless of age: an old open alert still needs someone.
    open_alerts, open_critical = (
        await db.execute(
            select(func.count(), func.count(case((SecurityEvent.severity == "critical", 1))))
            .select_from(Alert)
            .join(SecurityEvent, Alert.event_id == SecurityEvent.id)
            .where(Alert.status.in_(UNRESOLVED))
        )
    ).one()
    logs = await db.scalar(
        select(func.count(LogEntry.id)).where(
            LogEntry.occurred_at >= start, LogEntry.occurred_at < end
        )
    )
    return {
        "total_events": sum(by_severity.values()),
        "previous_events": previous or 0,
        "by_severity": by_severity,
        "open_alerts": open_alerts,
        "open_critical_alerts": open_critical,
        "log_count": logs or 0,
    }


async def _trend(
    db: AsyncSession,
    start: datetime,
    end: datetime,
    column: Any,
    values: dict[str, Any],
    where: ColumnElement[bool],
) -> dict[datetime, dict[str, int]]:
    """Aggregate per bucket. Buckets start at ``start``, so only the last can be partial."""
    _, step = _interval(start, end)
    bucket = func.date_bin(step, column, start).label("bucket")
    rows = await db.execute(
        select(bucket, *values.values())
        .where(column >= start, column < end, where)
        .group_by(bucket)
    )
    return {row[0]: dict(zip(values, map(int, row[1:]), strict=True)) for row in rows}


def _points(
    start: datetime, end: datetime, names: list[str], *found: dict[datetime, dict[str, int]]
) -> dict[str, Any]:
    name, step = _interval(start, end)
    points = []
    ts = start
    while ts < end:
        point: dict[str, Any] = {"ts": ts} | dict.fromkeys(names, 0)
        for part in found:
            point |= part.get(ts, {})
        points.append(point)
        ts += step
    return {"interval": name, "points": points}


async def traffic(db: AsyncSession, start: datetime, end: datetime) -> dict[str, Any]:
    values = {
        "requests": func.count(case((LogEntry.category == "web", 1))),
        "bytes_in": func.coalesce(func.sum(LogEntry.bytes_in), 0),
        "bytes_out": func.coalesce(func.sum(LogEntry.bytes_out), 0),
    }
    found = await _trend(
        db, start, end, LogEntry.occurred_at, values, LogEntry.category.in_(("web", "network"))
    )
    return _points(start, end, list(values), found)


async def logins(db: AsyncSession, start: datetime, end: datetime) -> dict[str, Any]:
    values = {
        "success": func.count(case((LogEntry.outcome == "success", 1))),
        "failure": func.count(case((LogEntry.outcome == "failure", 1))),
    }
    attempts = await _trend(
        db, start, end, LogEntry.occurred_at, values, LogEntry.action == "login"
    )
    anomalous = await _trend(
        db,
        start,
        end,
        SecurityEvent.last_seen,
        {"anomalous": func.count()},
        and_(
            SecurityEvent.event_type == "anomalous_login",
            ~select(Alert.id)
            .where(Alert.event_id == SecurityEvent.id, Alert.is_false_positive)
            .exists(),
        ),
    )
    return _points(start, end, [*values, "anomalous"], attempts, anomalous)


async def threat_types(db: AsyncSession, start: datetime, end: datetime) -> list[dict[str, Any]]:
    count = func.count().label("count")
    rows = await db.execute(
        select(SecurityEvent.event_type, count)
        .outerjoin(Alert, Alert.event_id == SecurityEvent.id)
        .where(_events_between(start, end))
        .group_by(SecurityEvent.event_type)
        .order_by(count.desc(), SecurityEvent.event_type)
    )
    return [{"event_type": kind, "count": total} for kind, total in rows]


async def timeline(
    db: AsyncSession, start: datetime, end: datetime, limit: int
) -> list[dict[str, Any]]:
    rows = await db.execute(
        select(SecurityEvent, Alert.id, Alert.status)
        .outerjoin(Alert, Alert.event_id == SecurityEvent.id)
        .where(_events_between(start, end))
        .order_by(SecurityEvent.last_seen.desc(), SecurityEvent.id)
        .limit(limit)
    )
    return [
        {
            "id": event.id,
            "alert_id": alert_id,
            "alert_status": status,
            "event_type": event.event_type,
            "title": event.title,
            "severity": event.severity,
            "risk_score": event.risk_score,
            "source_ip": str(event.source_ip) if event.source_ip else None,
            "username": event.username,
            "last_seen": event.last_seen,
        }
        for event, alert_id, status in rows
    ]
