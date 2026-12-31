import uuid
from typing import Any

from fastapi import APIRouter, Depends

from app.api.deps import (
    DbSession,
    EventFilters,
    Paging,
    Period,
    SearchText,
    ShortText,
    get_current_user,
)
from app.core.enums import LogCategory, LogOutcome, SourceType
from app.schemas.common import IpString, Page
from app.schemas.security import EventRead, LogFilter, LogRead
from app.services import records as service

router = APIRouter(dependencies=[Depends(get_current_user)])


@router.get("/logs", response_model=Page[LogRead], tags=["logs"], summary="搜尋日誌")
async def list_logs(
    db: DbSession,
    page: Paging,
    period: Period,
    source_type: SourceType | None = None,
    category: LogCategory | None = None,
    outcome: LogOutcome | None = None,
    source_ip: IpString | None = None,
    username: ShortText = None,
    q: SearchText = None,
) -> dict[str, Any]:
    filters = LogFilter(
        start=period.start,
        end=period.end,
        source_type=source_type,
        category=category,
        outcome=outcome,
        source_ip=source_ip,
        username=username,
        q=q,
    )
    return await service.list_logs(db, page, filters)


@router.get("/logs/{log_id}", response_model=LogRead, tags=["logs"], summary="日誌詳情")
async def get_log(log_id: uuid.UUID, db: DbSession) -> Any:
    return await service.get_log(db, log_id)


@router.get("/events", response_model=Page[EventRead], tags=["events"], summary="搜尋安全事件")
async def list_events(db: DbSession, page: Paging, filters: EventFilters) -> dict[str, Any]:
    return await service.list_events(db, page, filters)


@router.get("/events/{event_id}", response_model=EventRead, tags=["events"], summary="事件詳情")
async def get_event(event_id: uuid.UUID, db: DbSession) -> Any:
    return await service.get_event(db, event_id)


@router.get(
    "/events/{event_id}/logs", response_model=Page[LogRead], tags=["events"], summary="證據日誌"
)
async def list_event_logs(event_id: uuid.UUID, db: DbSession, page: Paging) -> dict[str, Any]:
    return await service.list_event_logs(db, event_id, page)
