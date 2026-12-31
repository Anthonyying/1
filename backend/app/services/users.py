import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.enums import RoleName
from app.core.errors import AppError, not_found
from app.core.security import hash_password
from app.models import Role, User
from app.schemas.common import PageParams
from app.schemas.user import (
    MIN_PASSWORD_LENGTH,
    CurrentUser,
    UserCreate,
    UserUpdate,
    normalize_username,
)
from app.services.audit import RequestInfo, record_audit
from app.services.query import paginate


async def _get_role(db: AsyncSession, name: str) -> Role:
    return (await db.scalars(select(Role).where(Role.name == name))).one()


async def _lock_admin_role(db: AsyncSession) -> None:
    """讓會影響管理員人數的操作依序執行，系統才不會失去最後一位管理員。"""
    await db.scalars(select(Role).where(Role.name == RoleName.ADMIN).with_for_update())


async def list_users(db: AsyncSession, page: PageParams) -> dict[str, Any]:
    return await paginate(db, select(User), page, User.username)


async def list_assignable(db: AsyncSession) -> list[User]:
    users = await db.scalars(
        select(User).where(User.is_active).order_by(User.display_name, User.username)
    )
    return list(users)


async def create_user(
    db: AsyncSession, info: RequestInfo, actor: CurrentUser, body: UserCreate
) -> User:
    if await db.scalar(select(User.id).where(User.username == body.username)):
        raise AppError(409, "conflict", "此帳號已被使用")
    user = User(
        username=body.username,
        display_name=body.display_name,
        password_hash=await hash_password(body.password.get_secret_value()),
        role=await _get_role(db, body.role),
        token_valid_after=datetime.now(UTC),
    )
    db.add(user)
    await db.flush()
    record_audit(
        db,
        info,
        "user.create",
        actor_id=actor.id,
        target_type="user",
        target_id=user.id,
        details={"username": user.username, "role": body.role},
    )
    await db.commit()
    return user


async def update_user(
    db: AsyncSession, info: RequestInfo, actor: CurrentUser, user_id: uuid.UUID, body: UserUpdate
) -> User:
    await _lock_admin_role(db)
    user = await db.scalar(
        select(User)
        .where(User.id == user_id)
        .with_for_update(of=User)
        .execution_options(populate_existing=True)
    )
    if user is None:
        raise not_found("使用者")

    before = {"display_name": user.display_name, "role": user.role.name, "active": user.is_active}
    after = {
        "display_name": body.display_name if body.display_name is not None else user.display_name,
        "role": body.role.value if body.role is not None else user.role.name,
        "active": body.is_active if body.is_active is not None else user.is_active,
    }
    changes: dict[str, Any] = {
        key: {"from": before[key], "to": after[key]} for key in before if before[key] != after[key]
    }
    if not changes and body.password is None:
        return user

    def is_effective_admin(state: dict[str, Any]) -> bool:
        return state["active"] and state["role"] == RoleName.ADMIN

    if is_effective_admin(before) and not is_effective_admin(after):
        another = await db.scalar(
            select(User.id)
            .join(User.role)
            .where(User.id != user.id, User.is_active, Role.name == RoleName.ADMIN)
            .limit(1)
        )
        if another is None:
            raise AppError(409, "conflict", "系統至少需要保留一位啟用中的管理員")

    user.display_name = after["display_name"]
    if "role" in changes:
        user.role = await _get_role(db, after["role"])
    user.is_active = after["active"]
    if body.password is not None:
        user.password_hash = await hash_password(body.password.get_secret_value())
        changes["password"] = "reset"  # noqa: S105 - 只記錄發生過重設
    if "active" in changes or body.password is not None:
        user.token_valid_after = datetime.now(UTC)
    record_audit(
        db,
        info,
        "user.update",
        actor_id=actor.id,
        target_type="user",
        target_id=user.id,
        details={"changes": changes},
    )
    await db.commit()
    return user


async def ensure_admin(db: AsyncSession, settings: Settings) -> bool:
    """沒有任何使用者時建立管理員，回傳是否有建立。可重複執行，不會覆蓋既有帳號。"""
    await _lock_admin_role(db)
    if await db.scalar(select(User.id).limit(1)):
        return False
    password = settings.admin_password.get_secret_value() if settings.admin_password else ""
    if len(password) < MIN_PASSWORD_LENGTH:
        raise SystemExit(f"首次啟動必須設定 ADMIN_PASSWORD，至少 {MIN_PASSWORD_LENGTH} 個字元")
    username = normalize_username(settings.admin_username)
    user = User(
        username=username,
        display_name="系統管理員",
        password_hash=await hash_password(password),
        role=await _get_role(db, RoleName.ADMIN),
        token_valid_after=datetime.now(UTC),
    )
    db.add(user)
    await db.flush()
    record_audit(
        db,
        RequestInfo(),
        "user.create",
        target_type="user",
        target_id=user.id,
        details={"username": username, "role": RoleName.ADMIN, "source": "startup"},
    )
    await db.commit()
    return True
