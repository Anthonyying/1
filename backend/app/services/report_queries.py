"""報告專用的統計查詢。儀表板已有的數字一律沿用 services/dashboard.py，避免兩邊不一致。"""

from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import and_, case, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.enums import BatchStatus, EventType, LogCategory, LogOutcome, Severity
from app.detection.scoring import entity_risk
from app.models import Alert, IngestBatch, LogEntry, SecurityEvent
from app.services.dashboard import GENUINE, events_between, fill_trend, trend

RISK_LOOKBACK = timedelta(days=7)
SERIOUS = (Severity.HIGH, Severity.CRITICAL)

Rows = list[dict[str, Any]]

_alert_of_event = Alert.event_id == SecurityEvent.id
_serious_count = func.count(case((SecurityEvent.severity.in_(SERIOUS), 1)))


def _logs_between(start: datetime, end: datetime) -> Any:
    return and_(LogEntry.occurred_at >= start, LogEntry.occurred_at < end)


async def _all(db: AsyncSession, query: Any) -> Rows:
    return [dict(row) for row in (await db.execute(query)).mappings()]


async def unanalyzed_logs(db: AsyncSession, start: datetime, end: datetime) -> int:
    """所屬批次尚未完成偵測的日誌數。"""
    query = (
        select(func.count())
        .select_from(LogEntry)
        .join(IngestBatch, LogEntry.batch_id == IngestBatch.id)
        .where(_logs_between(start, end), IngestBatch.status != BatchStatus.COMPLETED)
    )
    return await db.scalar(query) or 0


async def alert_activity(db: AsyncSession, start: datetime, end: datetime) -> dict[str, int]:
    created = and_(Alert.created_at >= start, Alert.created_at < end)
    resolved = and_(
        Alert.resolved_at >= start, Alert.resolved_at < end, Alert.is_false_positive.is_(False)
    )
    row = (
        await db.execute(
            select(func.count(case((created, 1))), func.count(case((resolved, 1)))).select_from(
                Alert
            )
        )
    ).one()
    return {"created": row[0], "resolved": row[1]}


async def false_positives(db: AsyncSession, start: datetime, end: datetime) -> int:
    query = (
        select(func.count())
        .select_from(SecurityEvent)
        .join(Alert, _alert_of_event)
        .where(
            SecurityEvent.last_seen >= start,
            SecurityEvent.last_seen < end,
            Alert.is_false_positive,
        )
    )
    return await db.scalar(query) or 0


async def by_type(db: AsyncSession, start: datetime, end: datetime) -> Rows:
    count = func.count().label("count")
    return await _all(
        db,
        select(
            SecurityEvent.event_type,
            count,
            _serious_count.label("serious"),
            func.max(SecurityEvent.risk_score).label("max_score"),
            func.count(SecurityEvent.source_ip.distinct()).label("sources"),
            func.max(SecurityEvent.last_seen).label("last_seen"),
        )
        .outerjoin(Alert, _alert_of_event)
        .where(events_between(start, end))
        .group_by(SecurityEvent.event_type)
        .order_by(count.desc(), SecurityEvent.event_type),
    )


async def by_rule(db: AsyncSession, start: datetime, end: datetime) -> Rows:
    count = func.count().label("count")
    keys = (
        SecurityEvent.rule_id,
        SecurityEvent.detector,
        SecurityEvent.event_type,
        SecurityEvent.mitre_technique,
    )
    return await _all(
        db,
        select(*keys, count, func.max(SecurityEvent.risk_score).label("max_score"))
        .outerjoin(Alert, _alert_of_event)
        .where(events_between(start, end))
        .group_by(*keys)
        .order_by(count.desc(), *keys),
    )


async def severity_trend(db: AsyncSession, start: datetime, end: datetime) -> Rows:
    values = {
        level.value: func.count(case((SecurityEvent.severity == level, 1))) for level in Severity
    }
    false_positive = (
        select(Alert.id).where(_alert_of_event, Alert.is_false_positive).correlate(SecurityEvent)
    )
    found = await trend(db, start, end, SecurityEvent.last_seen, values, ~false_positive.exists())
    return fill_trend(start, end, list(values), found)["points"]


async def top_events(
    db: AsyncSession,
    start: datetime,
    end: datetime,
    limit: int,
    event_types: tuple[EventType, ...] = (),
    *,
    with_ip_only: bool = False,
) -> Rows:
    """風險最高的事件，同分時較新的在前。"""
    query = (
        select(SecurityEvent, Alert.status)
        .outerjoin(Alert, _alert_of_event)
        .where(events_between(start, end))
        .order_by(SecurityEvent.risk_score.desc(), SecurityEvent.last_seen.desc(), SecurityEvent.id)
        .limit(limit)
    )
    if event_types:
        query = query.where(SecurityEvent.event_type.in_(event_types))
    if with_ip_only:
        query = query.where(SecurityEvent.source_ip.is_not(None))
    return [
        {
            "severity": event.severity,
            "risk_score": event.risk_score,
            "event_type": event.event_type,
            "title": event.title,
            "reasons": "；".join(r["description"].rstrip("。") for r in event.reasons),
            "source_ip": event.source_ip,
            "username": event.username,
            "last_seen": event.last_seen,
            "status": status,
        }
        for event, status in await db.execute(query)
    ]


async def failed_logins_by(
    db: AsyncSession, start: datetime, end: datetime, column: Any, other: Any, limit: int
) -> Rows:
    """依來源 IP 或帳號統計登入，只列出有失敗紀錄者。"""
    failures = func.count(case((LogEntry.outcome == LogOutcome.FAILURE, 1)))
    return await _all(
        db,
        select(
            column.label("entity"),
            failures.label("failures"),
            func.count(case((LogEntry.outcome == LogOutcome.SUCCESS, 1))).label("successes"),
            func.count(other.distinct()).label("others"),
            func.max(LogEntry.occurred_at).label("last_seen"),
        )
        .where(_logs_between(start, end), LogEntry.action == "login", column.is_not(None))
        .group_by(column)
        .having(failures > 0)
        .order_by(failures.desc(), column)
        .limit(limit),
    )


async def ip_risks(db: AsyncSession, start: datetime, end: datetime) -> Rows:
    """期間內有事件的來源 IP，依期間結束時的風險分數排序。

    分數公式與 GET /risk/entities 相同，但以 end 為計算時間，並納入 end 之前 7 天的事件。
    """
    rows = await db.execute(
        select(
            SecurityEvent.source_ip,
            SecurityEvent.risk_score,
            SecurityEvent.event_type,
            SecurityEvent.last_seen,
        )
        .outerjoin(Alert, _alert_of_event)
        .where(
            GENUINE,
            SecurityEvent.source_ip.is_not(None),
            SecurityEvent.last_seen >= min(start, end - RISK_LOOKBACK),
            SecurityEvent.last_seen < end,
        )
    )
    events = defaultdict(list)
    for row in rows:
        events[row.source_ip].append(row)
    result = []
    for ip, found in events.items():
        inside = [row for row in found if row.last_seen >= start]
        if not inside:
            continue
        result.append(
            {
                "source_ip": ip,
                "score": entity_risk([(row.risk_score, row.last_seen) for row in found], end),
                "events": len(inside),
                "max_score": max(row.risk_score for row in inside),
                "event_types": sorted({row.event_type for row in inside}),
                "last_seen": max(row.last_seen for row in inside),
            }
        )
    return sorted(
        result, key=lambda row: (-row["score"], -row["max_score"], -row["events"], row["source_ip"])
    )


async def ip_activity(
    db: AsyncSession, start: datetime, end: datetime, ips: list[str]
) -> dict[str, dict[str, Any]]:
    """這些 IP 在期間內的日誌活動。"""
    if not ips:
        return {}
    failed_login = and_(LogEntry.action == "login", LogEntry.outcome == LogOutcome.FAILURE)
    rows = await _all(
        db,
        select(
            LogEntry.source_ip,
            func.count(case((failed_login, 1))).label("failed_logins"),
            func.count(case((LogEntry.category == LogCategory.WEB, 1))).label("requests"),
            func.coalesce(func.sum(LogEntry.bytes_out), 0).label("bytes_out"),
        )
        .where(_logs_between(start, end), LogEntry.source_ip.in_(ips))
        .group_by(LogEntry.source_ip),
    )
    return {row.pop("source_ip"): row | {"bytes_out": int(row["bytes_out"])} for row in rows}
