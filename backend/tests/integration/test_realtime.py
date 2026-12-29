import pytest
from starlette.websockets import WebSocketDisconnect

from app.api import ws


@pytest.fixture(autouse=True)
def subscribed(client):
    client.portal.call(client.app.state.realtime.subscribed.wait)


def _token(headers):
    return headers["Authorization"].split()[1]


def test_alert_update_reaches_connected_clients(client, database, user):
    alert_id = database.add_alert()
    with client.websocket_connect("/ws") as socket:
        socket.send_json({"type": "auth", "token": _token(user)})
        assert socket.receive_json() == {"type": "auth.ok"}
        client.patch(f"/api/v1/alerts/{alert_id}", headers=user, json={"status": "investigating"})
        # Redis pub/sub 不分資料庫編號，平行執行時會收到其他測試的通知
        while (message := socket.receive_json())["data"]["id"] != alert_id:
            pass
    assert message["type"] == "alert.updated"
    assert message["data"] == {
        "id": alert_id,
        "status": "investigating",
        "is_false_positive": False,
    }


@pytest.mark.parametrize(
    "first", ["not json", "[]", '{"type": "auth"}', '{"type": "auth", "token": "x"}']
)
def test_invalid_first_message_is_refused(client, first):
    with client.websocket_connect("/ws") as socket:
        socket.send_text(first)
        with pytest.raises(WebSocketDisconnect) as closed:
            socket.receive_json()
    assert closed.value.code == 4401


def test_silent_client_is_disconnected(client, monkeypatch):
    monkeypatch.setattr(ws, "AUTH_TIMEOUT_SECONDS", 0.1)
    with client.websocket_connect("/ws") as socket, pytest.raises(WebSocketDisconnect) as closed:
        socket.receive_json()
    assert closed.value.code == 4401


def test_connection_closes_after_logout(client, user, monkeypatch):
    monkeypatch.setattr(ws, "PING_SECONDS", 0.5)
    with client.websocket_connect("/ws") as socket:
        socket.send_json({"type": "auth", "token": _token(user)})
        assert socket.receive_json() == {"type": "auth.ok"}
        while socket.receive_json()["type"] != "ping":
            pass
        client.post("/api/v1/auth/logout", headers=user)
        with pytest.raises(WebSocketDisconnect) as closed:
            while True:
                socket.receive_json()
    assert closed.value.code == 4401
    assert not client.app.state.realtime._queues
