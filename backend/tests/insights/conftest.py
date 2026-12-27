"""Runs the real app on a real PostgreSQL and Redis. Skipped unless both test URLs are set.

The database in TEST_DATABASE_URL is emptied, so its name has to end in "_test".
"""

import asyncio
import os
import subprocess
import sys
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

import pytest
from fastapi.testclient import TestClient
from redis import Redis
from sqlalchemy import text

from app.ai.factory import get_provider
from app.ai.mock import MockProvider
from app.core.config import Settings
from app.db.session import create_engine, create_session_factory
from app.main import create_app
from tests.insights.seed import seed

HERE = Path(__file__).parent
PASSWORD = "insights-test-password"


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    if os.environ.get("TEST_DATABASE_URL") and os.environ.get("TEST_REDIS_URL"):
        return
    skip = pytest.mark.skip(reason="set TEST_DATABASE_URL and TEST_REDIS_URL")
    for item in items:
        if item.path.parent == HERE:
            item.add_marker(skip)


@pytest.fixture(scope="session")
def now() -> datetime:
    return datetime.now(UTC)


@pytest.fixture(scope="session")
def app(now: datetime):
    url = os.environ["TEST_DATABASE_URL"]
    if not urlsplit(url).path.endswith("_test"):
        pytest.exit("TEST_DATABASE_URL must name a database that ends in _test")
    env = {
        "DATABASE_URL": url,
        "REDIS_URL": os.environ["TEST_REDIS_URL"],
        "JWT_SECRET": "test-secret-that-is-long-enough-123456",
        "ADMIN_PASSWORD": PASSWORD,
    }
    settings = Settings(database_url=url, redis_url=env["REDIS_URL"], jwt_secret=env["JWT_SECRET"])

    async def with_database(step) -> None:
        engine = create_engine(settings)
        async with create_session_factory(engine)() as db:
            await step(db)
        await engine.dispose()

    async def reset(db) -> None:
        await db.execute(text("DROP SCHEMA public CASCADE"))
        await db.execute(text("CREATE SCHEMA public"))
        await db.commit()

    asyncio.run(with_database(reset))
    for command in (["alembic", "upgrade", "head"], ["app.cli", "init"]):
        subprocess.run(  # noqa: S603
            [sys.executable, "-m", *command], cwd=HERE.parents[1], env=os.environ | env, check=True
        )
    asyncio.run(with_database(lambda db: seed(db, now)))
    app = create_app(settings)
    app.dependency_overrides[get_provider] = MockProvider
    return app


@pytest.fixture(scope="session")
def anonymous(app) -> Iterator[TestClient]:
    with TestClient(app, client=("127.0.0.1", 50000)) as client:
        yield client


@pytest.fixture(scope="session")
def token(anonymous: TestClient) -> str:
    login = {"username": "admin", "password": PASSWORD}
    return anonymous.post("/api/v1/auth/login", json=login).json()["access_token"]


@pytest.fixture
def client(anonymous: TestClient, token: str) -> Iterator[TestClient]:
    with Redis.from_url(os.environ["TEST_REDIS_URL"]) as redis:
        for key in redis.scan_iter("ai:requests:*"):
            redis.delete(key)
    anonymous.headers["Authorization"] = f"Bearer {token}"
    yield anonymous
    del anonymous.headers["Authorization"]
