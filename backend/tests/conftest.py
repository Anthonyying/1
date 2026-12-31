"""整合測試使用真正的 PostgreSQL 與 Redis。

每個測試都從已遷移的範本資料庫複製出一個新資料庫，因為 audit_logs 不允許清空。
連線由 TEST_DATABASE_URL 與 TEST_REDIS_URL 指定；沒有設定時測試會失敗而不是略過。
"""

import asyncio
import os
import subprocess
import sys
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import redis
from fastapi.testclient import TestClient
from sqlalchemy import make_url, text
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

from app.core.config import Settings
from app.db.session import create_engine, create_session_factory
from app.main import create_app
from app.models import Alert, SecurityEvent
from app.services.users import ensure_admin

BACKEND_DIR = Path(__file__).parent.parent
ADMIN_PASSWORD = "admin-password-for-tests"
USER_PASSWORD = "user-password-for-tests"
# 背景工作會自行寫入報告，由 test_reports.py 直接測試
os.environ["DAILY_REPORT_ENABLED"] = "false"
INGEST_KEY = "ingest-key-for-tests"
JWT_SECRET = "unit-test-secret-that-is-long-enough"


def _required(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        pytest.fail(f"整合測試需要環境變數 {name}，設定方式見 backend/README.md", pytrace=False)
    return value


@pytest.fixture(scope="session")
def server_url() -> str:
    return _required("TEST_DATABASE_URL")


@pytest.fixture(scope="session")
def redis_url() -> str:
    """平行執行時（pytest -n），每個 worker 使用不同的 Redis 資料庫編號。"""
    base = _required("TEST_REDIS_URL").rsplit("/", 1)[0]
    worker = os.environ.get("PYTEST_XDIST_WORKER", "gw0").removeprefix("gw")
    return f"{base}/{15 - int(worker) % 15}"


def _run_sql(server_url: str, *statements: str) -> None:
    async def run() -> None:
        engine = create_async_engine(server_url, isolation_level="AUTOCOMMIT")
        async with engine.connect() as connection:
            for statement in statements:
                await connection.execute(text(statement))
        await engine.dispose()

    asyncio.run(run())


def _with_database(server_url: str, name: str) -> str:
    return make_url(server_url).set(database=name).render_as_string(hide_password=False)


def run_alembic(database_url: str, redis_url: str, *args: str) -> subprocess.CompletedProcess:
    env = os.environ | {
        "DATABASE_URL": database_url,
        "REDIS_URL": redis_url,
        "JWT_SECRET": JWT_SECRET,
    }
    return subprocess.run(  # noqa: S603 - 參數皆由測試指定
        [sys.executable, "-m", "alembic", *args],
        cwd=BACKEND_DIR,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )


@pytest.fixture(scope="session")
def template_database(server_url: str, redis_url: str) -> Iterator[str]:
    name = f"sentinel_template_{uuid.uuid4().hex[:12]}"
    _run_sql(server_url, f"CREATE DATABASE {name}")
    try:
        result = run_alembic(_with_database(server_url, name), redis_url, "upgrade", "head")
        assert result.returncode == 0, result.stderr
        yield name
    finally:
        _run_sql(server_url, f"DROP DATABASE {name} WITH (FORCE)")


@pytest.fixture
def database_url(server_url: str, template_database: str) -> Iterator[str]:
    name = f"sentinel_test_{uuid.uuid4().hex[:12]}"
    _run_sql(server_url, f"CREATE DATABASE {name} TEMPLATE {template_database}")
    yield _with_database(server_url, name)
    _run_sql(server_url, f"DROP DATABASE {name} WITH (FORCE)")


@pytest.fixture
def settings(database_url: str, redis_url: str, tmp_path: Path) -> Settings:
    return Settings(
        database_url=database_url,
        redis_url=redis_url,
        jwt_secret=JWT_SECRET,
        admin_username="admin",
        admin_password=ADMIN_PASSWORD,
        ingest_api_key=INGEST_KEY,
        model_dir=tmp_path / "models",
        log_level="WARNING",
    )


@pytest.fixture
def clean_redis(redis_url: str) -> redis.Redis:
    """清除本專案使用的鍵，不影響同一個 Redis 的其他資料。"""
    client = redis.Redis.from_url(redis_url, decode_responses=True)
    for key in client.scan_iter("auth:*"):
        client.delete(key)
    return client


@dataclass
class Database:
    """在測試中直接讀寫資料庫，用於準備資料與核對結果。"""

    settings: Settings

    def run(self, action: Callable[[AsyncSession], Any]) -> Any:
        async def execute() -> Any:
            engine = create_engine(self.settings)
            async with create_session_factory(engine)() as session:
                result = await action(session)
                await session.commit()
            await engine.dispose()
            return result

        return asyncio.run(execute())

    def add_alert(self, risk_score: int = 75, **event_fields: Any) -> str:
        now = datetime.now(UTC)
        fields = {
            "dedup_key": uuid.uuid4().hex,
            "event_type": "brute_force",
            "detector": "rule",
            "rule_id": "AUTH-001",
            "title": "SSH 暴力破解",
            "risk_score": risk_score,
            "confidence": 0.9,
            "source_ip": "203.0.113.5",
            "username": "root",
            "first_seen": now - timedelta(minutes=5),
            "last_seen": now,
            "event_count": 12,
            "reasons": [
                {"code": "failures", "description": "登入失敗", "observed": 12, "threshold": 5}
            ],
        } | event_fields

        async def insert(session: AsyncSession) -> str:
            event = SecurityEvent(**fields)
            session.add(event)
            await session.flush()
            alert = Alert(event_id=event.id)
            session.add(alert)
            await session.flush()
            return str(alert.id)

        return self.run(insert)


@pytest.fixture
def database(settings: Settings) -> Database:
    db = Database(settings)
    db.run(lambda session: ensure_admin(session, settings))
    return db


@pytest.fixture
def client(database: Database, clean_redis: redis.Redis) -> Iterator[TestClient]:
    with TestClient(create_app(database.settings), client=("192.0.2.1", 50000)) as test_client:
        yield test_client


def login(client: TestClient, username: str, password: str) -> dict[str, str]:
    response = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


@pytest.fixture
def admin(client: TestClient) -> dict[str, str]:
    return login(client, "admin", ADMIN_PASSWORD)


@pytest.fixture
def user(client: TestClient, admin: dict[str, str]) -> dict[str, str]:
    response = client.post(
        "/api/v1/users",
        headers=admin,
        json={"username": "analyst", "display_name": "分析師", "password": USER_PASSWORD},
    )
    assert response.status_code == 201, response.text
    return login(client, "analyst", USER_PASSWORD)
