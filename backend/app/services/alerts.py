import uuid
from datetime import UTC, datetime
from typing import Any

from redis.asyncio import Redis
from sqlalchemy import Select, case, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import contains_eager, joinedload

from app.core.enums import AlertStatus, NoteKind, RoleName
from app.core.errors import AppError, forbidden, not_found
from app.models import Alert, AlertNote, SecurityEvent, User
from app.schemas.common import PageParams
from app.schemas.security import AlertFilter, AlertSort, AlertUpdate, FalsePositiveUpdate
from app.schemas.user import CurrentUser
from app.services.audit import RequestInfo, record_audit
from app.services.query import equals, paginate, within
from app.services.realtime import publish
from app.services.records import event_conditions

TRANSITIONS: dict[AlertStatus, frozenset[AlertStatus]] = {
    AlertStatus.OPEN: frozenset({AlertStatus.INVESTIGATING, AlertStatus.RESOLVED}),
    AlertStatus.INVESTIGATING: frozenset({AlertStatus.OPEN, AlertStatus.RESOLVED}),
    AlertStatus.RESOLVED: frozenset({AlertStatus.INVESTIGATING, AlertStatus.CLOSED}),
    AlertStatus.CLOSED: frozenset({AlertStatus.INVESTIGATING}),
}
STATUS_LABELS = {
    AlertStatus.OPEN: "待處理",
    AlertStatus.INVESTIGATING: "調查中",
    AlertStatus.RESOLVED: "已解決",
    AlertStatus.CLOSED: "已關閉",
}
SORT_COLUMNS = {
    "created_at": Alert.created_at,
    "updated_at": Alert.updated_at,
    "last_seen": SecurityEvent.last_seen,
    "risk_score": SecurityEvent.risk_score,
    # 依處理流程排序，而不是依字母
    "status": case({s.value: i for i, s in enumerate(AlertStatus)}, value=Alert.status),
}


def check_transition(
    current: AlertStatus, target: AlertStatus, role: RoleName, *, is_false_positive: bool
) -> None:
    """依 docs/api.md 的狀態轉換表檢查，不允許時拋出 AppError。"""
    if target not in TRANSITIONS[current]:
        raise AppError(
            409,
            "invalid_transition",
            f"「{STATUS_LABELS[current]}」的警報不能直接改為「{STATUS_LABELS[target]}」",
        )
    if is_false_positive:
        raise AppError(409, "invalid_transition", "請先取消誤報標記，再變更狀態")
    if current == AlertStatus.CLOSED and role != RoleName.ADMIN:
        raise forbidden("只有管理員可以重新開啟已關閉的警報")


def _query() -> Select[tuple[Alert]]:
    return (
        select(Alert)
        .join(Alert.event)
        .options(contains_eager(Alert.event), joinedload(Alert.assignee))
    )


async def list_alerts(
    db: AsyncSession, page: PageParams, filters: AlertFilter, sort: AlertSort
) -> dict[str, Any]:
    query = _query().where(
        *event_conditions(filters),
        *within(Alert.created_at, filters),
        *equals(
            {
                Alert.assignee_id: filters.assignee_id,
                Alert.is_false_positive: filters.is_false_positive,
            }
        ),
    )
    if filters.status:
        query = query.where(Alert.status.in_(filters.status))
    column = SORT_COLUMNS[sort.removeprefix("-")]
    order = column.desc() if sort.startswith("-") else column.asc()
    return await paginate(db, query, page, order, Alert.id)


async def get_alert(db: AsyncSession, alert_id: uuid.UUID, *, lock: bool = False) -> Alert:
    query = _query().where(Alert.id == alert_id)
    if lock:
        query = query.with_for_update(of=Alert)
    alert = await db.scalar(query.execution_options(populate_existing=True))
    if alert is None:
        raise not_found("警報")
    return alert


def _set_status(alert: Alert, target: AlertStatus) -> None:
    alert.status = target
    if target in (AlertStatus.OPEN, AlertStatus.INVESTIGATING):
        alert.resolved_at = None
    elif alert.resolved_at is None:
        alert.resolved_at = datetime.now(UTC)


async def _save(
    db: AsyncSession,
    redis: Redis,
    info: RequestInfo,
    actor: CurrentUser,
    alert: Alert,
    action: str,
    notes: list[AlertNote],
) -> Alert:
    """在同一個交易寫入處理紀錄與審計紀錄，commit 後才發布即時訊息。"""
    db.add_all(notes)
    record_audit(
        db,
        info,
        action,
        actor_id=actor.id,
        target_type="alert",
        target_id=alert.id,
        details={
            "changes": {note.kind: {"from": note.old_value, "to": note.new_value} for note in notes}
        },
    )
    await db.commit()
    alert = await get_alert(db, alert.id)
    await publish(
        redis,
        "alert.updated",
        {
            "id": str(alert.id),
            "status": alert.status,
            "is_false_positive": alert.is_false_positive,
        },
    )
    return alert


async def update_alert(
    db: AsyncSession,
    redis: Redis,
    info: RequestInfo,
    actor: CurrentUser,
    alert_id: uuid.UUID,
    body: AlertUpdate,
) -> Alert:
    alert = await get_alert(db, alert_id, lock=True)
    notes = []
    if body.status is not None and body.status != alert.status:
        current = AlertStatus(alert.status)
        check_transition(
            current, body.status, actor.role, is_false_positive=alert.is_false_positive
        )
        _set_status(alert, body.status)
        notes.append(
            AlertNote(
                alert_id=alert.id,
                author_id=actor.id,
                kind=NoteKind.STATUS_CHANGE,
                old_value=current.value,
                new_value=body.status.value,
            )
        )
    if "assignee_id" in body.model_fields_set and body.assignee_id != alert.assignee_id:
        assignee = None
        if body.assignee_id is not None:
            assignee = await db.get(User, body.assignee_id)
            if assignee is None or not assignee.is_active:
                raise AppError(400, "bad_request", "指派的使用者不存在或已停用")
        notes.append(
            AlertNote(
                alert_id=alert.id,
                author_id=actor.id,
                kind=NoteKind.ASSIGNMENT,
                old_value=alert.assignee.display_name if alert.assignee else None,
                new_value=assignee.display_name if assignee else None,
            )
        )
        alert.assignee_id = body.assignee_id
    if not notes:
        return alert
    return await _save(db, redis, info, actor, alert, "alert.update", notes)


async def set_false_positive(
    db: AsyncSession,
    redis: Redis,
    info: RequestInfo,
    actor: CurrentUser,
    alert_id: uuid.UUID,
    body: FalsePositiveUpdate,
) -> Alert:
    """標記誤報會關閉警報，取消標記則改回調查中。"""
    alert = await get_alert(db, alert_id, lock=True)
    if alert.is_false_positive == body.value:
        return alert
    alert.is_false_positive = body.value
    _set_status(alert, AlertStatus.CLOSED if body.value else AlertStatus.INVESTIGATING)
    note = AlertNote(
        alert_id=alert.id,
        author_id=actor.id,
        kind=NoteKind.FALSE_POSITIVE,
        body=body.reason,
        old_value=str(not body.value).lower(),
        new_value=str(body.value).lower(),
    )
    return await _save(db, redis, info, actor, alert, "alert.false_positive", [note])


async def list_notes(db: AsyncSession, alert_id: uuid.UUID) -> list[AlertNote]:
    await get_alert(db, alert_id)
    notes = await db.scalars(
        select(AlertNote)
        .options(joinedload(AlertNote.author))
        .where(AlertNote.alert_id == alert_id)
        .order_by(AlertNote.created_at, AlertNote.id)
    )
    return list(notes)


async def add_note(
    db: AsyncSession, info: RequestInfo, actor: CurrentUser, alert_id: uuid.UUID, body: str
) -> AlertNote:
    await get_alert(db, alert_id)
    note = AlertNote(
        alert_id=alert_id,
        author=await db.get(User, actor.id),
        kind=NoteKind.NOTE,
        body=body,
    )
    db.add(note)
    await db.flush()
    record_audit(
        db,
        info,
        "alert.note",
        actor_id=actor.id,
        target_type="alert",
        target_id=alert_id,
        details={"note_id": str(note.id)},
    )
    await db.commit()
    return note
