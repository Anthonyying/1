import uuid
from typing import Any

from fastapi import APIRouter

from app.api.deps import AlertFilters, DbSession, Info, LoggedIn, Paging, RedisClient
from app.schemas.common import Page
from app.schemas.security import (
    AlertRead,
    AlertSort,
    AlertUpdate,
    FalsePositiveUpdate,
    NoteCreate,
    NoteRead,
)
from app.services import alerts as service

router = APIRouter(prefix="/alerts", tags=["alerts"])


@router.get("", response_model=Page[AlertRead], summary="搜尋警報")
async def list_alerts(
    _: LoggedIn,
    db: DbSession,
    page: Paging,
    filters: AlertFilters,
    sort: AlertSort = "-created_at",
) -> dict[str, Any]:
    return await service.list_alerts(db, page, filters, sort)


@router.get("/{alert_id}", response_model=AlertRead, summary="警報詳情")
async def get_alert(alert_id: uuid.UUID, _: LoggedIn, db: DbSession) -> Any:
    return await service.get_alert(db, alert_id)


@router.patch("/{alert_id}", response_model=AlertRead, summary="變更狀態或指派人員")
async def update_alert(
    alert_id: uuid.UUID,
    body: AlertUpdate,
    actor: LoggedIn,
    db: DbSession,
    redis: RedisClient,
    info: Info,
) -> Any:
    return await service.update_alert(db, redis, info, actor, alert_id, body)


@router.put("/{alert_id}/false-positive", response_model=AlertRead, summary="標記或取消誤報")
async def set_false_positive(
    alert_id: uuid.UUID,
    body: FalsePositiveUpdate,
    actor: LoggedIn,
    db: DbSession,
    redis: RedisClient,
    info: Info,
) -> Any:
    return await service.set_false_positive(db, redis, info, actor, alert_id, body)


@router.get("/{alert_id}/notes", response_model=list[NoteRead], summary="處理紀錄")
async def list_notes(alert_id: uuid.UUID, _: LoggedIn, db: DbSession) -> Any:
    return await service.list_notes(db, alert_id)


@router.post("/{alert_id}/notes", response_model=NoteRead, status_code=201, summary="新增處理備註")
async def add_note(
    alert_id: uuid.UUID, body: NoteCreate, actor: LoggedIn, db: DbSession, info: Info
) -> Any:
    return await service.add_note(db, info, actor, alert_id, body.body)
