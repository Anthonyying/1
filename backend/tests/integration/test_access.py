"""F6：每個端點都要有未登入與權限不足的測試。"""

import uuid

import pytest

PUBLIC = {("GET", "/api/v1/health"), ("POST", "/api/v1/auth/login")}
ADMIN_ONLY = {
    ("GET", "/api/v1/users"),
    ("POST", "/api/v1/users"),
    ("PATCH", "/api/v1/users/{user_id}"),
    ("GET", "/api/v1/audit-logs"),
    ("POST", "/api/v1/ingest/files"),
    ("POST", "/api/v1/ingest/logs"),
    ("POST", "/api/v1/ingest/batches/{batch_id}/detect"),
}


READABLE = [
    "logs",
    "events",
    "alerts",
    "users/assignable",
    "auth/me",
    "ingest/batches",
    "risk/entities?entity_type=ip",
]


def _endpoints(client):
    paths = client.get("/api/v1/openapi.json").json()["paths"]
    return {(method.upper(), path) for path, methods in paths.items() for method in methods}


def _fill(path):
    return "/".join(str(uuid.uuid4()) if part.startswith("{") else part for part in path.split("/"))


def test_every_endpoint_requires_login_unless_listed_as_public(client):
    endpoints = _endpoints(client)
    assert PUBLIC | ADMIN_ONLY <= endpoints
    for method, path in endpoints - PUBLIC:
        response = client.request(method, _fill(path))
        assert response.status_code == 401, (method, path)
        assert response.json()["error"]["code"] == "token_invalid"


@pytest.mark.parametrize(("method", "path"), sorted(ADMIN_ONLY))
def test_regular_user_cannot_use_admin_endpoints(client, user, method, path):
    response = client.request(method, _fill(path), headers=user)
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "forbidden"


@pytest.mark.parametrize(
    "path",
    READABLE,
)
def test_regular_user_can_read_security_data(client, user, path):
    assert client.get(f"/api/v1/{path}", headers=user).status_code == 200


def test_role_change_applies_to_existing_tokens(client, admin, user):
    me = client.get("/api/v1/auth/me", headers=user).json()
    client.patch(f"/api/v1/users/{me['id']}", headers=admin, json={"role": "admin"})
    assert client.get("/api/v1/users", headers=user).status_code == 200
    client.patch(f"/api/v1/users/{me['id']}", headers=admin, json={"role": "user"})
    assert client.get("/api/v1/users", headers=user).status_code == 403
