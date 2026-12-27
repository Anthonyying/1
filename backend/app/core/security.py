"""密碼雜湊與 JWT。"""

import asyncio
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

from app.core.config import Settings

ALGORITHM = "HS256"
_hasher = PasswordHasher()
# 帳號不存在時也做一次雜湊比對，避免從回應時間推測帳號是否存在
_DUMMY_HASH = _hasher.hash(uuid.uuid4().hex)


class InvalidTokenError(Exception):
    pass


@dataclass(frozen=True)
class TokenClaims:
    user_id: uuid.UUID
    jti: str
    issued_at: datetime
    expires_at: datetime


def _verify(password: str, password_hash: str | None) -> bool:
    try:
        _hasher.verify(password_hash or _DUMMY_HASH, password)
    except (VerificationError, InvalidHashError):
        return False
    return password_hash is not None


# Argon2 刻意耗費 CPU，放到執行緒才不會阻塞 event loop
async def hash_password(password: str) -> str:
    return await asyncio.to_thread(_hasher.hash, password)


async def verify_password(password: str, password_hash: str | None) -> bool:
    return await asyncio.to_thread(_verify, password, password_hash)


def create_access_token(
    user_id: uuid.UUID, issued_at: datetime, settings: Settings
) -> tuple[str, int]:
    """回傳 token 與有效秒數。

    iat 保留小數（RFC 7519 允許），與 token_valid_after 比較時才能精確到同一秒之內。
    """
    lifetime = timedelta(minutes=settings.jwt_expire_minutes)
    token = jwt.encode(
        {
            "sub": str(user_id),
            "jti": uuid.uuid4().hex,
            "iat": issued_at.timestamp(),
            "exp": issued_at + lifetime,
        },
        settings.jwt_secret.get_secret_value(),
        algorithm=ALGORITHM,
    )
    return token, int(lifetime.total_seconds())


def decode_access_token(token: str, settings: Settings) -> TokenClaims:
    try:
        payload = jwt.decode(
            token,
            settings.jwt_secret.get_secret_value(),
            algorithms=[ALGORITHM],
            options={"require": ["sub", "jti", "iat", "exp"]},
        )
        return TokenClaims(
            user_id=uuid.UUID(payload["sub"]),
            jti=payload["jti"],
            issued_at=datetime.fromtimestamp(payload["iat"], UTC),
            expires_at=datetime.fromtimestamp(payload["exp"], UTC),
        )
    except (jwt.PyJWTError, ValueError, TypeError) as exc:
        raise InvalidTokenError from exc
