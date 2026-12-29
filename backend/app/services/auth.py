"""登入、token 驗證與撤銷。Redis 無法使用時一律拒絕（回應 503），不會略過撤銷檢查。"""

import hashlib
from datetime import UTC, datetime

from redis.asyncio import Redis
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.enums import AuditOutcome
from app.core.errors import AppError, token_invalid
from app.core.security import (
    InvalidTokenError,
    TokenClaims,
    create_access_token,
    decode_access_token,
    hash_password,
    verify_password,
)
from app.models import User
from app.schemas.user import CurrentUser
from app.services.audit import RequestInfo, record_audit


def _revoked_key(jti: str) -> str:
    return f"auth:revoked:{jti}"


def _attempts_key(username: str, ip: str | None) -> str:
    # 帳號由使用者輸入，雜湊後長度固定
    return f"auth:attempts:{hashlib.sha256(f'{ip}|{username}'.encode()).hexdigest()}"


async def _reserve_attempt(redis: Redis, key: str, settings: Settings) -> int:
    """先計數再驗證密碼，並行請求才無法繞過上限；驗證成功後會清除計數。"""
    async with redis.pipeline(transaction=True) as pipe:
        pipe.incr(key)
        pipe.expire(key, settings.login_window_seconds, nx=True)
        attempts, _ = await pipe.execute()
    return attempts


async def _rate_limited(redis: Redis, key: str) -> AppError:
    retry_after = max(await redis.ttl(key), 1)
    return AppError(
        429,
        "rate_limited",
        "嘗試次數過多，請稍後再試",
        headers={"Retry-After": str(retry_after)},
    )


async def login(
    db: AsyncSession,
    redis: Redis,
    settings: Settings,
    info: RequestInfo,
    username: str,
    password: str,
) -> dict[str, object]:
    # 在驗證密碼前取得時間：若密碼同時被變更，這個 token 會早於 token_valid_after 而失效
    issued_at = datetime.now(UTC)
    username = username.strip().lower().replace("\x00", "")
    key = _attempts_key(username, info.ip)

    async def fail(reason: str) -> None:
        record_audit(
            db,
            info,
            "auth.login",
            outcome=AuditOutcome.FAILURE,
            details={"username": username, "reason": reason},
        )
        await db.commit()

    attempts = await _reserve_attempt(redis, key, settings)
    if attempts > settings.login_max_failures:
        # 每個限流週期只記一筆，避免持續嘗試灌滿審計紀錄
        if attempts == settings.login_max_failures + 1:
            await fail("rate_limited")
        raise await _rate_limited(redis, key)

    user = await db.scalar(select(User).where(User.username == username))
    matched = await verify_password(password, user.password_hash if user else None)
    if user is None or not matched or not user.is_active:
        await fail("inactive" if matched else "bad_credentials")
        raise AppError(401, "invalid_credentials", "帳號或密碼錯誤")

    await redis.delete(key)
    user.last_login_at = issued_at
    record_audit(db, info, "auth.login", actor_id=user.id)
    await db.commit()
    token, expires_in = create_access_token(user.id, issued_at, settings)
    return {"access_token": token, "expires_in": expires_in, "user": user}


async def authenticate(
    db: AsyncSession, redis: Redis, settings: Settings, token: str
) -> tuple[CurrentUser, TokenClaims]:
    try:
        claims = decode_access_token(token, settings)
    except InvalidTokenError as exc:
        raise token_invalid("登入憑證無效或已過期") from exc
    if await redis.exists(_revoked_key(claims.jti)):
        raise token_invalid("已登出，請重新登入")
    user = await db.scalar(
        select(User).where(User.id == claims.user_id).execution_options(populate_existing=True)
    )
    if user is None or not user.is_active or claims.issued_at < user.token_valid_after:
        raise token_invalid("登入憑證已失效，請重新登入")
    return CurrentUser.model_validate(user), claims


async def logout(
    db: AsyncSession, redis: Redis, info: RequestInfo, user: CurrentUser, claims: TokenClaims
) -> None:
    remaining = int((claims.expires_at - datetime.now(UTC)).total_seconds()) + 1
    await redis.set(_revoked_key(claims.jti), "1", ex=max(remaining, 1))
    record_audit(db, info, "auth.logout", actor_id=user.id)
    await db.commit()


async def change_password(
    db: AsyncSession,
    redis: Redis,
    settings: Settings,
    info: RequestInfo,
    current: CurrentUser,
    old_password: str,
    new_password: str,
) -> None:
    key = _attempts_key(current.username, info.ip)
    if await _reserve_attempt(redis, key, settings) > settings.login_max_failures:
        raise await _rate_limited(redis, key)
    user = await db.scalar(select(User).where(User.id == current.id).with_for_update(of=User))
    if user is None or not await verify_password(old_password, user.password_hash):
        record_audit(
            db, info, "auth.change_password", actor_id=current.id, outcome=AuditOutcome.FAILURE
        )
        await db.commit()
        raise AppError(400, "bad_request", "目前的密碼不正確")
    user.password_hash = await hash_password(new_password)
    user.token_valid_after = datetime.now(UTC)
    record_audit(db, info, "auth.change_password", actor_id=user.id)
    await db.commit()
    await redis.delete(key)
