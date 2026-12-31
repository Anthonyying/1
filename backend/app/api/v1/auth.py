from typing import Any

from fastapi import APIRouter

from app.api.deps import AppSettings, Auth, DbSession, Info, LoggedIn, RedisClient
from app.schemas.user import ChangePasswordRequest, CurrentUser, LoginRequest, TokenResponse
from app.services import auth as service

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/login", response_model=TokenResponse, summary="登入")
async def login(
    body: LoginRequest, db: DbSession, redis: RedisClient, settings: AppSettings, info: Info
) -> dict[str, Any]:
    return await service.login(
        db, redis, settings, info, body.username, body.password.get_secret_value()
    )


@router.post("/logout", status_code=204, summary="登出並撤銷目前的 token")
async def logout(auth: Auth, db: DbSession, redis: RedisClient, info: Info) -> None:
    user, claims = auth
    await service.logout(db, redis, info, user, claims)


@router.get("/me", summary="目前登入的使用者")
async def me(user: LoggedIn) -> CurrentUser:
    return user


@router.post("/change-password", status_code=204, summary="變更密碼，所有既有 token 失效")
async def change_password(
    body: ChangePasswordRequest,
    user: LoggedIn,
    db: DbSession,
    redis: RedisClient,
    settings: AppSettings,
    info: Info,
) -> None:
    await service.change_password(
        db,
        redis,
        settings,
        info,
        user,
        body.current_password.get_secret_value(),
        body.new_password.get_secret_value(),
    )
