from fastapi.testclient import TestClient

from app.main import create_app
from tests.conftest import run_alembic


def test_migration_matches_models_and_can_be_reversed(database_url, redis_url):
    for args in (["check"], ["downgrade", "base"], ["upgrade", "head"], ["check"]):
        result = run_alembic(database_url, redis_url, *args)
        assert result.returncode == 0, result.stdout + result.stderr


def test_health_and_docs(client):
    assert client.get("/api/v1/health").json() == {
        "status": "ok",
        "database": "ok",
        "redis": "ok",
    }
    assert client.get("/api/v1/docs").status_code == 200


def test_unknown_path_uses_the_error_format(client):
    response = client.get("/api/v1/nope", headers={"X-Request-ID": "bad id\t"})
    error = response.json()["error"]
    assert (response.status_code, error["code"]) == (404, "not_found")
    assert error["request_id"] == response.headers["X-Request-ID"] != "bad id\t"


def test_unhandled_errors_hide_internal_details(settings, clean_redis):
    app = create_app(settings)

    @app.get("/boom")
    async def boom():
        raise RuntimeError("secret detail")

    with TestClient(app) as client:
        response = client.get("/boom")
    assert response.status_code == 500
    assert response.json()["error"]["code"] == "internal_error"
    assert response.json()["error"]["request_id"]
    assert "secret detail" not in response.text


def test_database_outage_returns_503(settings, clean_redis):
    broken = settings.model_copy(
        update={"database_url": "postgresql+asyncpg://x:y@127.0.0.1:1/none"}
    )
    with TestClient(create_app(broken)) as client:
        response = client.post("/api/v1/auth/login", json={"username": "a", "password": "b"})
        assert response.status_code == 503
        assert client.get("/api/v1/health").json()["database"] == "unavailable"
