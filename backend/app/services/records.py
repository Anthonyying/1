"""日誌與安全事件的唯讀查詢。"""

import uuid
from typing import Any

from sqlalchemy import ColumnElement, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import not_found
from app.models import EventLog, LogEntry, SecurityEvent
from app.schemas.common import PageParams
from app.schemas.security import EventFilter, LogFilter
from app.services.query import contains, equals, paginate, within


async def list_logs(db: AsyncSession, page: PageParams, filters: LogFilter) -> dict[str, Any]:
    query = select(LogEntry).where(
        *equals(
            {
                LogEntry.source_type: filters.source_type,
                LogEntry.category: filters.category,
                LogEntry.outcome: filters.outcome,
                LogEntry.source_ip: filters.source_ip,
                LogEntry.username: filters.username,
            }
        ),
        *within(LogEntry.occurred_at, filters),
        *contains(filters.q, LogEntry.message, LogEntry.hostname),
    )
    return await paginate(db, query, page, LogEntry.occurred_at.desc(), LogEntry.id)


async def get_log(db: AsyncSession, log_id: uuid.UUID) -> LogEntry:
    entry = await db.get(LogEntry, log_id)
    if entry is None:
        raise not_found("日誌")
    return entry


def event_conditions(filters: EventFilter) -> list[ColumnElement[bool]]:
    """不含時間條件，因為事件與警報使用不同的時間欄位。"""
    conditions = equals(
        {
            SecurityEvent.event_type: filters.event_type,
            SecurityEvent.source_ip: filters.source_ip,
            SecurityEvent.username: filters.username,
        }
    )
    if filters.severity:
        conditions.append(SecurityEvent.severity.in_(filters.severity))
    return conditions + contains(filters.q, SecurityEvent.title, SecurityEvent.username)


async def list_events(db: AsyncSession, page: PageParams, filters: EventFilter) -> dict[str, Any]:
    query = select(SecurityEvent).where(
        *event_conditions(filters), *within(SecurityEvent.last_seen, filters)
    )
    return await paginate(db, query, page, SecurityEvent.last_seen.desc(), SecurityEvent.id)


async def get_event(db: AsyncSession, event_id: uuid.UUID) -> SecurityEvent:
    event = await db.get(SecurityEvent, event_id)
    if event is None:
        raise not_found("安全事件")
    return event


async def list_event_logs(
    db: AsyncSession, event_id: uuid.UUID, page: PageParams
) -> dict[str, Any]:
    await get_event(db, event_id)
    query = (
        select(LogEntry)
        .join(EventLog, EventLog.log_id == LogEntry.id)
        .where(EventLog.event_id == event_id)
    )
    return await paginate(db, query, page, LogEntry.occurred_at, LogEntry.id)
