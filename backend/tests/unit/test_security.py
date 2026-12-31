import asyncio
import uuid
from datetime import UTC, datetime, timedelta

import jwt
import pytest
from pydantic import ValidationError

from app.core.config import Settings
from app.core.security import (
    InvalidTokenError,
    create_access_token,
    decode_access_token,
    hash_password,
    verify_password,
)

SECRET = "x" * 32


def make_settings(secret: str = SECRET) -> Settings:
    return Settings(database_url="postgresql://unused", redis_url="redis://x", jwt_secret=secret)


def test_password_hash_round_trip():
    hashed = asyncio.run(hash_password("correct horse battery"))
    assert hashed.startswith("$argon2id$")
    assert asyncio.run(verify_password("correct horse battery", hashed))
    assert not asyncio.run(verify_password("wrong", hashed))


@pytest.mark.parametrize("stored", [None, "not-a-hash"])
def test_missing_or_damaged_hash_never_matches(stored):
    assert not asyncio.run(verify_password("anything", stored))


def test_token_round_trip_keeps_sub_second_issue_time():
    user_id, issued_at = uuid.uuid4(), datetime.now(UTC)
    token, expires_in = create_access_token(user_id, issued_at, make_settings())
    claims = decode_access_token(token, make_settings())
    assert claims.user_id == user_id
    assert abs(claims.issued_at - issued_at) < timedelta(microseconds=5)
    assert expires_in == 3600


def test_expired_token_is_rejected():
    token, _ = create_access_token(
        uuid.uuid4(), datetime.now(UTC) - timedelta(hours=2), make_settings()
    )
    with pytest.raises(InvalidTokenError):
        decode_access_token(token, make_settings())


def _payload(**overrides):
    now = datetime.now(UTC)
    return {
        "sub": str(uuid.uuid4()),
        "jti": "a",
        "iat": now,
        "exp": now + timedelta(hours=1),
    } | overrides


@pytest.mark.parametrize(
    "token",
    [
        "not-a-token",
        jwt.encode(_payload(), "y" * 32, algorithm="HS256"),
        jwt.encode(_payload(), None, algorithm="none"),
        jwt.encode(_payload(), "z" * 64, algorithm="HS512"),
        jwt.encode(_payload(sub="not-a-uuid"), SECRET, algorithm="HS256"),
        jwt.encode({"sub": str(uuid.uuid4())}, SECRET, algorithm="HS256"),
    ],
    ids=["garbage", "wrong-key", "alg-none", "other-alg", "bad-subject", "missing-claims"],
)
def test_forged_or_incomplete_tokens_are_rejected(token):
    with pytest.raises(InvalidTokenError):
        decode_access_token(token, make_settings())


def test_short_jwt_secret_is_rejected():
    with pytest.raises(ValidationError, match="32"):
        make_settings("too-short")
