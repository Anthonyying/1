import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Query

from app.api.deps import Admin, DbSession, Info, LoggedIn, Paging, Period
from app.schemas.common import Page
from app.schemas.user import AuditLogRead, UserBrief, UserCreate, UserRead, UserUpdate
from app.services import users as service
from app.services.audit import list_audit_logs

router = APIRouter(tags=["users"])


@router.get("/users", response_model=Page[UserRead], summary="使用者列表（管理員）")
async def list_users(_: Admin, db: DbSession, page: Paging) -> dict[str, Any]:
    return await service.list_users(db, page)


@router.post("/users", response_model=UserRead, status_code=201, summary="建立使用者（管理員）")
async def create_user(body: UserCreate, actor: Admin, db: DbSession, info: Info) -> Any:
    return await service.create_user(db, info, actor, body)


@router.get("/users/assignable", response_model=list[UserBrief], summary="可指派警報的使用者")
async def list_assignable(_: LoggedIn, db: DbSession) -> Any:
    return await service.list_assignable(db)


@router.patch("/users/{user_id}", response_model=UserRead, summary="修改使用者（管理員）")
async def update_user(
    user_id: uuid.UUID, body: UserUpdate, actor: Admin, db: DbSession, info: Info
) -> Any:
    return await service.update_user(db, info, actor, user_id, body)


@router.get(
    "/audit-logs", response_model=Page[AuditLogRead], tags=["audit"], summary="審計日誌（管理員）"
)
async def audit_logs(
    _: Admin,
    db: DbSession,
    page: Paging,
    period: Period,
    actor_id: uuid.UUID | None = None,
    action: Annotated[str | None, Query(max_length=64)] = None,
) -> dict[str, Any]:
    return await list_audit_logs(db, page, period, actor_id, action)
