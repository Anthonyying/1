from concurrent.futures import ThreadPoolExecutor

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError

from app.models import AuditLog, User
from app.services.users import ensure_admin
from tests.conftest import USER_PASSWORD, login

USERS = "/api/v1/users"


def _me(client, headers):
    return client.get("/api/v1/auth/me", headers=headers).json()


def test_create_and_list_users(client, admin):
    body = {"username": "New.User", "display_name": " 新人 ", "password": USER_PASSWORD}
    created = client.post(USERS, headers=admin, json=body)
    assert created.status_code == 201
    assert created.json()["username"] == "new.user"
    assert created.json()["display_name"] == "新人"
    assert created.json()["role"] == "user"
    assert client.post(USERS, headers=admin, json=body).status_code == 409
    page = client.get(f"{USERS}?page_size=1&page=2", headers=admin).json()
    assert (page["total"], page["items"][0]["username"]) == (2, "new.user")


@pytest.mark.parametrize(
    "change",
    [
        {"password": "short"},
        {"username": "a b"},
        {"role": "root"},
        {"display_name": " "},
        {"is_admin": True},
    ],
)
def test_invalid_user_is_rejected_without_echoing_the_password(client, admin, change):
    body = {"username": "valid", "display_name": "x", "password": USER_PASSWORD} | change
    response = client.post(USERS, headers=admin, json=body)
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation_error"
    assert body["password"] not in response.text


def test_the_last_admin_cannot_be_demoted_or_disabled(client, admin):
    url = f"{USERS}/{_me(client, admin)['id']}"
    for change in ({"role": "user"}, {"is_active": False}):
        response = client.patch(url, headers=admin, json=change)
        assert (response.status_code, response.json()["error"]["code"]) == (409, "conflict")


def test_two_admins_cannot_demote_each_other_at_the_same_time(client, admin, user):
    second = _me(client, user)["id"]
    client.patch(f"{USERS}/{second}", headers=admin, json={"role": "admin"})
    targets = [(admin, second), (user, _me(client, admin)["id"])]
    with ThreadPoolExecutor(2) as pool:
        codes = list(
            pool.map(
                lambda t: (
                    client.patch(f"{USERS}/{t[1]}", headers=t[0], json={"role": "user"}).status_code
                ),
                targets,
            )
        )
    assert codes.count(200) == 1
    remaining = admin if codes[0] == 200 else user
    assert client.get(USERS, headers=remaining).status_code == 200


def test_admin_password_reset_and_reactivation_do_not_revive_old_tokens(client, admin, user):
    url = f"{USERS}/{_me(client, user)['id']}"
    client.patch(url, headers=admin, json={"is_active": False})
    client.patch(url, headers=admin, json={"is_active": True})
    assert client.get("/api/v1/auth/me", headers=user).status_code == 401
    fresh = login(client, "analyst", USER_PASSWORD)
    client.patch(url, headers=admin, json={"password": "reset-by-the-admin"})
    assert client.get("/api/v1/auth/me", headers=fresh).status_code == 401
    login(client, "analyst", "reset-by-the-admin")


def test_changes_are_audited_without_secrets(client, admin, user):
    user_id = _me(client, user)["id"]
    client.patch(
        f"{USERS}/{user_id}",
        headers=admin | {"X-Request-ID": "trace-1"},
        json={"display_name": "改名", "password": "reset-by-the-admin"},
    )
    response = client.get("/api/v1/audit-logs?action=user.update", headers=admin)
    (entry,) = response.json()["items"]
    assert entry["actor"]["username"] == "admin"
    assert entry["target_id"] == user_id
    assert entry["request_id"] == "trace-1"
    assert entry["details"]["changes"]["display_name"] == {"from": "分析師", "to": "改名"}
    assert "reset-by-the-admin" not in response.text


@pytest.mark.parametrize(
    "statement",
    ["UPDATE audit_logs SET action = 'x'", "DELETE FROM audit_logs", "TRUNCATE audit_logs"],
)
def test_audit_log_is_append_only(database, statement):
    with pytest.raises(DBAPIError, match="append-only"):
        database.run(lambda s: s.execute(text(statement)))


def test_startup_does_not_overwrite_an_existing_admin(database, settings):
    changed = settings.model_copy(update={"admin_username": "second"})
    assert database.run(lambda s: ensure_admin(s, changed)) is False
    assert database.run(lambda s: s.scalar(select(func.count(User.id)))) == 1
    assert database.run(lambda s: s.scalar(select(func.count(AuditLog.id)))) == 1


def test_first_start_requires_a_strong_admin_password(settings, database):
    async def without_users(session):
        await session.execute(text("ALTER TABLE audit_logs DISABLE TRIGGER USER"))
        await session.execute(text("DELETE FROM audit_logs"))
        await session.execute(text("DELETE FROM users"))
        await ensure_admin(session, settings.model_copy(update={"admin_password": None}))

    with pytest.raises(SystemExit, match="ADMIN_PASSWORD"):
        database.run(without_users)
