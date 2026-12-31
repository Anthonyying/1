"""把 log_entries 讀成偵測引擎使用的 NormalizedLog。"""

import uuid
from collections.abc import Sequence
from dataclasses import fields
from datetime import datetime, timedelta

from sqlalchemy import ColumnElement, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.enums import LogCategory, LogOutcome
from app.detection import NormalizedLog
from app.models import LogEntry

FIELDS = tuple(field.name for field in fields(NormalizedLog))

# 各規則需要的回看期間，見 docs/modules.md
_RECENT = timedelta(hours=1)
_TRANSFERS = timedelta(days=7)
_LOGINS = timedelta(days=30)


async def load_logs(
    db: AsyncSession, *conditions: ColumnElement[bool], limit: int | None = None
) -> list[NormalizedLog]:
    query = select(*(getattr(LogEntry, name) for name in FIELDS)).where(*conditions)
    if limit is not None:
        query = query.order_by(LogEntry.occurred_at.desc()).limit(limit)
    return [NormalizedLog(*row) for row in await db.execute(query)]


async def load_window(db: AsyncSession, start: datetime, end: datetime) -> Sequence[NormalizedLog]:
    """載入 start 至 end 的日誌，以及判斷這段期間所需的回看資料。

    end 之後再多取一小時：補匯入較早的日誌時，原本已存在的後續日誌可能因此達到門檻。
    """
    recent = (start - _RECENT).replace(minute=0, second=0, microsecond=0)
    logs = await load_logs(
        db, LogEntry.occurred_at >= recent, LogEntry.occurred_at <= end + _RECENT
    )
    logs += await load_logs(
        db,
        LogEntry.occurred_at >= start - _LOGINS,
        LogEntry.occurred_at < recent,
        LogEntry.category == LogCategory.AUTH,
        LogEntry.action == "login",
        LogEntry.outcome == LogOutcome.SUCCESS,
    )
    # NET-001 只需要每小時的總量，在資料庫加總後以一筆代表，避免載入 7 天的全部日誌。
    hour = func.date_trunc("hour", LogEntry.occurred_at, "UTC").label("hour")
    totals = await db.execute(
        select(hour, LogEntry.source_ip, func.sum(LogEntry.bytes_out))
        .where(
            LogEntry.occurred_at >= start - _TRANSFERS,
            LogEntry.occurred_at < recent,
            LogEntry.source_ip.is_not(None),
            LogEntry.bytes_out > 0,
        )
        .group_by(hour, LogEntry.source_ip)
    )
    logs += [
        NormalizedLog(
            id=uuid.uuid4(),
            occurred_at=at,
            source_type="generic",
            category="network",
            action="hourly_total",
            outcome="unknown",
            message="",
            raw="",
            source_ip=ip,
            bytes_out=int(total),
        )
        for at, ip, total in totals
    ]
    return logs
