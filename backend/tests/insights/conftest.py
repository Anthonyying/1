"""Runs the real app on its own seeded database, shared by the tests in this directory."""

import asyncio
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient
from redis import Redis

from app.ai.factory import get_provider
from app.ai.mock import MockProvider
from app.core.config import Settings
from app.db.session import create_engine, create_session_factory
from app.main import create_app
from app.services.users import ensure_admin
from tests.conftest import ADMIN_PASSWORD, JWT_SECRET, _run_sql, _with_database
from tests.insights.seed import seed


@pytest.fixture(scope="session")
def now() -> datetime:
    return datetime.now(UTC)


@pytest.fixture(scope="session")
def app(server_url: str, redis_url: str, template_database: str, now: datetime) -> Iterator:
    name = f"sentinel_test_{uuid.uuid4().hex[:12]}"
    _run_sql(server_url, f"CREATE DATABASE {name} TEMPLATE {template_database}")
    settings = Settings(
        database_url=_with_database(server_url, name),
        redis_url=redis_url,
        jwt_secret=JWT_SECRET,
        admin_username="admin",
        admin_password=ADMIN_PASSWORD,
    )

    async def prepare() -> None:
        engine = create_engine(settings)
        async with create_session_factory(engine)() as db:
            await ensure_admin(db, settings)
            await seed(db, now)
        await engine.dispose()

    try:
        asyncio.run(prepare())
        app = create_app(settings)
        app.dependency_overrides[get_provider] = MockProvider
        yield app
    finally:
        _run_sql(server_url, f"DROP DATABASE {name} WITH (FORCE)")


@pytest.fixture(scope="session")
def anonymous(app) -> Iterator[TestClient]:
    with TestClient(app, client=("127.0.0.1", 50000)) as client:
        yield client


@pytest.fixture(scope="session")
def token(anonymous: TestClient) -> str:
    login = {"username": "admin", "password": ADMIN_PASSWORD}
    return anonymous.post("/api/v1/auth/login", json=login).json()["access_token"]


@pytest.fixture
def client(anonymous: TestClient, token: str, redis_url: str) -> Iterator[TestClient]:
    with Redis.from_url(redis_url) as redis:
        for key in redis.scan_iter("ai:requests:*"):
            redis.delete(key)
    anonymous.headers["Authorization"] = f"Bearer {token}"
    yield anonymous
    del anonymous.headers["Authorization"]
