import pytest
import redis as redis_lib
from fastapi.testclient import TestClient
from sqlalchemy import update

from app.main import create_app
from app.models import User
from tests.conftest import ADMIN_PASSWORD, USER_PASSWORD, login

LOGIN = "/api/v1/auth/login"
ME = "/api/v1/auth/me"
NEW_PASSWORD = "a-brand-new-password"


def test_login_returns_token_and_user(client):
    response = client.post(LOGIN, json={"username": " ADMIN ", "password": ADMIN_PASSWORD})
    body = response.json()
    assert response.status_code == 200
    assert body["token_type"] == "bearer"
    assert body["expires_in"] == 3600
    assert body["user"]["role"] == "admin"
    assert "password" not in response.text


@pytest.mark.parametrize("username", ["admin", "nobody", "null\x00byte"])
def test_wrong_credentials_give_the_same_answer(client, username):
    response = client.post(LOGIN, json={"username": username, "password": "wrong"})
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "invalid_credentials"
    assert response.json()["error"]["message"] == "帳號或密碼錯誤"


def test_logout_revokes_only_the_current_token(client):
    first, second = (login(client, "admin", ADMIN_PASSWORD) for _ in range(2))
    assert client.post("/api/v1/auth/logout", headers=first).status_code == 204
    response = client.get(ME, headers=first)
    assert (response.status_code, response.json()["error"]["code"]) == (401, "token_invalid")
    assert client.get(ME, headers=second).status_code == 200


def test_revocation_entry_expires_with_the_token(client, admin, clean_redis):
    client.post("/api/v1/auth/logout", headers=admin)
    (key,) = clean_redis.keys("auth:revoked:*")
    assert 3500 < clean_redis.ttl(key) <= 3601


def test_repeated_failures_are_rate_limited(client, admin):
    for _ in range(5):
        assert client.post(LOGIN, json={"username": "admin", "password": "x"}).status_code == 401
    for _ in range(3):
        response = client.post(LOGIN, json={"username": "admin", "password": ADMIN_PASSWORD})
        assert response.status_code == 429
        assert response.json()["error"]["code"] == "rate_limited"
        assert 0 < int(response.headers["Retry-After"]) <= 900
    # 其他帳號不受影響
    assert client.post(LOGIN, json={"username": "other", "password": "x"}).status_code == 401
    # 限流期間只留下一筆審計紀錄
    logs = client.get("/api/v1/audit-logs?action=auth.login&page_size=100", headers=admin).json()
    reasons = [item["details"].get("reason") for item in logs["items"]]
    assert reasons.count("rate_limited") == 1


def test_successful_login_resets_the_failure_count(client):
    for _ in range(2):
        for _ in range(4):
            client.post(LOGIN, json={"username": "admin", "password": "x"})
        login(client, "admin", ADMIN_PASSWORD)


def test_change_password_invalidates_every_existing_token(client, user):
    other = login(client, "analyst", USER_PASSWORD)
    url = "/api/v1/auth/change-password"
    wrong = {"current_password": "wrong", "new_password": NEW_PASSWORD}
    assert client.post(url, headers=user, json=wrong).status_code == 400
    right = {"current_password": USER_PASSWORD, "new_password": NEW_PASSWORD}
    assert client.post(url, headers=user, json=right).status_code == 204
    # 同一秒內簽發的舊 token 也必須失效，緊接著的新登入則必須有效
    assert client.get(ME, headers=user).status_code == 401
    assert client.get(ME, headers=other).status_code == 401
    assert client.get(ME, headers=login(client, "analyst", NEW_PASSWORD)).status_code == 200


def test_disabled_user_loses_access_immediately(client, database, user):
    database.run(
        lambda s: s.execute(update(User).where(User.username == "analyst").values(is_active=False))
    )
    assert client.get(ME, headers=user).status_code == 401
    response = client.post(LOGIN, json={"username": "analyst", "password": USER_PASSWORD})
    assert response.status_code == 401


def test_requests_are_refused_when_redis_is_down(client, admin, settings):
    broken = settings.model_copy(update={"redis_url": "redis://127.0.0.1:1/0"})
    with TestClient(create_app(broken)) as broken_client:
        response = broken_client.get(ME, headers=admin)
        assert response.status_code == 503
        assert response.json()["error"]["code"] == "service_unavailable"
        health = broken_client.get("/api/v1/health")
        assert health.status_code == 503
        assert health.json() == {"status": "unavailable", "database": "ok", "redis": "unavailable"}


def test_passwords_and_tokens_are_not_stored_in_redis(client, admin, redis_url):
    client.post("/api/v1/auth/logout", headers=admin)
    token = admin["Authorization"].split()[1]
    store = redis_lib.Redis.from_url(redis_url, decode_responses=True)
    assert all(token not in key for key in store.scan_iter("auth:*"))
