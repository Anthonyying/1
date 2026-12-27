import uuid
from dataclasses import dataclass
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import joinedload

from app.core.enums import AuditOutcome
from app.models import AuditLog
from app.schemas.common import PageParams, TimeRange
from app.services.query import equals, paginate, within


@dataclass(frozen=True)
class RequestInfo:
    """寫入審計紀錄所需的請求資訊。"""

    ip: str | None = None
    request_id: str | None = None


def record_audit(
    db: AsyncSession,
    info: RequestInfo,
    action: str,
    *,
    actor_id: uuid.UUID | None = None,
    target_type: str | None = None,
    target_id: object = None,
    outcome: AuditOutcome = AuditOutcome.SUCCESS,
    details: dict[str, Any] | None = None,
) -> None:
    """把審計紀錄加入目前的交易，與它描述的變更一起 commit。不可放入密碼或 token。"""
    db.add(
        AuditLog(
            actor_id=actor_id,
            action=action,
            target_type=target_type,
            target_id=str(target_id) if target_id is not None else None,
            outcome=outcome,
            ip_address=info.ip,
            request_id=info.request_id,
            details=details or {},
        )
    )


async def list_audit_logs(
    db: AsyncSession,
    page: PageParams,
    period: TimeRange,
    actor_id: uuid.UUID | None,
    action: str | None,
) -> dict[str, Any]:
    query = (
        select(AuditLog)
        .options(joinedload(AuditLog.actor))
        .where(
            *equals({AuditLog.actor_id: actor_id, AuditLog.action: action}),
            *within(AuditLog.created_at, period),
        )
    )
    return await paginate(db, query, page, AuditLog.created_at.desc(), AuditLog.id)
