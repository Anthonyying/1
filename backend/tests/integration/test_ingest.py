"""匯入 → 日誌 → 偵測 → 事件、警報與風險分數的完整流程。"""

import json
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import func, select

from app.core.redis import create_redis
from app.detection import entity_risk
from app.detection.synthetic import SyntheticLogs, web_line
from app.models import Alert, AuditLog, EntityRiskScore, EventLog, LogEntry, SecurityEvent
from app.services import detection as detection_service
from app.services.demo import seed_demo
from tests.conftest import INGEST_KEY

FILES = "/api/v1/ingest/files"
LINES = "/api/v1/ingest/logs"
IP = "203.0.113.50"
START = (datetime.now(UTC) - timedelta(hours=5)).replace(minute=0, second=0, microsecond=0)
LOGS = SyntheticLogs()


def upload(client, headers, lines, source_type="ssh", **form):
    content = lines if isinstance(lines, bytes) else "\n".join(lines).encode()
    return client.post(
        FILES,
        headers=headers,
        files={"file": ("auth.log", content)},
        data={"source_type": source_type, **form},
    )


def send(client, headers, lines, source_type="ssh"):
    response = client.post(
        LINES, headers=headers, json={"source_type": source_type, "lines": lines}
    )
    assert response.status_code == 201, response.text
    return response.json()


def items(client, headers, path, **params):
    response = client.get(f"/api/v1/{path}", headers=headers, params=params)
    assert response.status_code == 200, response.text
    return response.json()["items"]


def count(database, model):
    return database.run(lambda s: s.scalar(select(func.count()).select_from(model)))


# --- 完整流程 ---


def test_file_import_creates_events_alerts_and_risk(client, database, admin, user):
    response = upload(client, admin, [*LOGS.brute_force(START, succeeds=True), "garbage"])
    assert response.status_code == 201, response.text
    batch = response.json()
    assert batch["status"] == "completed"
    assert (batch["accepted_count"], batch["rejected_count"]) == (21, 1)
    assert batch["error_samples"] == [{"line": 22, "message": "不是有效的 syslog 格式"}]
    assert batch["created_by"]["display_name"]
    assert batch["filename"] == "auth.log"
    assert batch["detection"] == {"event_count": 1, "new_alert_count": 1, "model_version": None}
    listed = items(client, user, "ingest/batches")
    assert listed == [{k: v for k, v in batch.items() if k != "detection"}]

    (alert,) = items(client, user, "alerts")
    assert (alert["status"], alert["severity"], alert["risk_score"]) == ("open", "critical", 95)
    assert (alert["source_ip"], alert["username"], alert["event_count"]) == (IP, "root", 21)
    evidence = client.get(f"/api/v1/events/{alert['event_id']}/logs", headers=user).json()
    assert evidence["total"] == 21

    (risk,) = items(client, user, "risk/entities", entity_type="ip")
    expected = entity_risk([(95, datetime.fromisoformat(alert["last_seen"]))], datetime.now(UTC))
    assert risk["entity_value"] == IP
    assert abs(risk["score"] - expected) <= 1
    assert items(client, user, "risk/entities", entity_type="user")[0]["entity_value"] == "root"
    assert count(database, EntityRiskScore) == 2
    actions = database.run(lambda s: s.scalars(select(AuditLog.action)))
    assert "log.import" in actions.all()


def test_false_positive_is_removed_from_risk(client, admin):
    send(client, admin, LOGS.brute_force(START))
    (alert,) = items(client, admin, "alerts")
    client.put(
        f"/api/v1/alerts/{alert['id']}/false-positive",
        headers=admin,
        json={"value": True, "reason": "壓力測試"},
    )
    assert items(client, admin, "risk/entities", entity_type="ip") == []


def test_risk_matches_the_documented_formula(client, database, admin):
    now = datetime.now(UTC)
    events = [(95, now), (60, now - timedelta(hours=30)), (100, now - timedelta(days=8))]
    for score, last_seen in events:
        database.add_alert(score, last_seen=last_seen, first_seen=last_seen)
    (risk,) = items(client, admin, "risk/entities", entity_type="ip")
    assert (risk["score"], risk["event_count"]) == (entity_risk(events, now), 2)
    assert risk["severity"] == "critical"


# --- 跨批次與重跑 ---


def test_attack_split_across_batches_is_one_alert(client, admin):
    lines = LOGS.brute_force(START, count=20)
    results = [send(client, admin, part) for part in (lines[:3], lines[3:10], lines[10:])]
    assert [r["detection"]["new_alert_count"] for r in results] == [0, 1, 0]
    (alert,) = items(client, admin, "alerts")
    assert (alert["event_count"], alert["risk_score"]) == (20, 75)


def test_out_of_order_batches_are_connected(client, admin):
    lines = LOGS.brute_force(START, count=10, succeeds=True)
    send(client, admin, lines[-1:])
    send(client, admin, lines[:-1])
    (alert,) = items(client, admin, "alerts")
    assert alert["risk_score"] == 95


def test_escalation_reopens_a_resolved_alert_but_not_a_false_positive(client, admin):
    for number, ip in enumerate((IP, "203.0.113.51")):
        send(client, admin, LOGS.brute_force(START, ip=ip, count=10)[:10])
        (alert,) = items(client, admin, "alerts", source_ip=ip)
        path = f"/api/v1/alerts/{alert['id']}"
        if number == 0:
            client.patch(path, headers=admin, json={"status": "resolved"})
        else:
            body = {"value": True, "reason": "已確認"}
            client.put(f"{path}/false-positive", headers=admin, json=body)
        login = LOGS.login(START + timedelta(minutes=1), "root", ip)
        assert send(client, admin, login)["detection"]["new_alert_count"] == 0
        current = client.get(path, headers=admin).json()
        assert current["risk_score"] == 95
        assert current["status"] == ("investigating" if number == 0 else "closed")
        notes = client.get(f"{path}/notes", headers=admin).json()
        assert (notes[-1]["author"] is None) == (number == 0)


def test_detection_failure_keeps_logs_and_can_be_retried(client, database, admin, monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("boom")

    with monkeypatch.context() as patch:
        patch.setattr(detection_service, "detect", broken)
        batch = send(client, admin, LOGS.brute_force(START))
    assert (batch["status"], batch["detection"]) == ("failed", None)
    assert count(database, LogEntry) == 20
    assert count(database, SecurityEvent) == 0
    path = f"/api/v1/ingest/batches/{batch['id']}/detect"
    for expected in (1, 0):
        response = client.post(path, headers=admin)
        assert response.status_code == 200
        assert response.json()["status"] == "completed"
        assert response.json()["detection"]["new_alert_count"] == expected
    assert (count(database, Alert), count(database, EventLog)) == (1, 20)


def test_parallel_batches_do_not_create_duplicates(client, admin, database):
    lines = LOGS.brute_force(START, count=40)
    with ThreadPoolExecutor(4) as pool:
        results = list(pool.map(lambda n: send(client, admin, lines[n::4]), range(4)))
    assert {r["status"] for r in results} == {"completed"}
    (alert,) = items(client, admin, "alerts")
    assert alert["event_count"] == 40


def test_old_and_new_logs_in_one_batch(client, admin):
    old = START - timedelta(days=300)
    result = send(client, admin, LOGS.brute_force(old) + LOGS.brute_force(START))
    assert result["detection"]["event_count"] == 2


def test_outbound_transfer_uses_hourly_history(client, admin):
    first = START - timedelta(hours=30)
    history = [
        web_line(first + timedelta(hours=n), "192.0.2.10", size=1_000_000 + n) for n in range(24)
    ]
    send(client, admin, history, "web")
    result = send(client, admin, LOGS.bulk_download(START), "web")
    assert result["detection"]["event_count"] == 1
    (event,) = items(client, admin, "events")
    assert event["rule_id"] == "NET-001"


# --- 輸入檢查 ---


def test_duplicate_file_is_rejected(client, admin, database):
    lines = LOGS.brute_force(START)
    assert upload(client, admin, lines).status_code == 201
    again = upload(client, admin, lines)
    assert (again.status_code, again.json()["error"]["code"]) == (409, "duplicate_import")
    assert count(database, LogEntry) == 20


def test_simultaneous_duplicate_files(client, admin, database):
    lines = LOGS.brute_force(START)
    with ThreadPoolExecutor(4) as pool:
        codes = list(pool.map(lambda _: upload(client, admin, lines).status_code, range(4)))
    assert sorted(codes) == [201, 409, 409, 409]


def test_wrong_source_type_can_be_corrected(client, admin):
    lines = LOGS.brute_force(START)
    wrong = upload(client, admin, lines, source_type="web")
    assert (wrong.status_code, wrong.json()["error"]["code"]) == (422, "validation_error")
    assert wrong.json()["error"]["details"][0]["field"] == "line 1"
    assert upload(client, admin, lines).status_code == 201


def test_size_limits(client, admin):
    line = b"x" * 999 + b"\n"
    assert upload(client, admin, line * 10_600).status_code == 413
    assert upload(client, admin, b"x\n" * 50_001).status_code == 413
    body = {"source_type": "ssh", "lines": ["x"] * 5_001}
    assert client.post(LINES, headers=admin, json=body).status_code == 422


@pytest.mark.parametrize("form", [{"source_type": "xml"}, {"timezone": "Mars/Base"}])
def test_invalid_form_values(client, admin, form):
    assert upload(client, admin, ["x"], **form).status_code == 422


def test_timezone_is_applied(client, admin):
    line = "Mar  5 08:00:00 h sshd[1]: Connection closed by 10.0.0.1 port 22"
    assert upload(client, admin, [line], timezone="Asia/Taipei").status_code == 201
    assert items(client, admin, "logs")[0]["occurred_at"].endswith("T00:00:00Z")


def test_hostile_content_is_stored_safely(client, admin):
    record = {"time": START.isoformat(), "message": "a\x00b\ud800", "note": "'; DROP TABLE x"}
    record |= {"bytes": 10**30, "ip": "nope"}
    content = json.dumps(record).encode() + b"\n" + b'{"time": "' + b"9" * 70_000 + b'"}'
    batch = upload(client, admin, content, source_type="generic").json()
    assert (batch["accepted_count"], batch["rejected_count"]) == (1, 1)
    (entry,) = items(client, admin, "logs")
    assert (entry["message"], entry["bytes_out"], entry["source_ip"]) == ("ab", None, None)


# --- 金鑰 ---


def test_ingest_key_only_works_for_lines(client, database):
    key = {"X-Ingest-Key": INGEST_KEY}
    batch = send(client, key, LOGS.brute_force(START))
    assert (batch["created_by"], batch["filename"]) == (None, None)
    assert upload(client, key, ["x"]).status_code == 401
    assert client.get("/api/v1/ingest/batches", headers=key).status_code == 401
    wrong = client.post(LINES, headers={"X-Ingest-Key": "金鑰".encode()}, json={})
    assert wrong.status_code == 401


# --- 即時通知 ---


def test_new_alert_is_announced_after_commit(client, user):
    client.portal.call(client.app.state.realtime.subscribed.wait)
    with client.websocket_connect("/ws") as socket:
        socket.send_json({"type": "auth", "token": user["Authorization"].split()[1]})
        assert socket.receive_json() == {"type": "auth.ok"}
        send(client, {"X-Ingest-Key": INGEST_KEY}, LOGS.brute_force(START))
        (alert,) = items(client, user, "alerts")
        # Redis pub/sub 不分資料庫編號，平行執行時會收到其他測試的通知
        while (message := socket.receive_json())["data"].get("id") != alert["id"]:
            pass
    assert message["type"] == "alert.created"
    assert message["data"] == {k: alert[k] for k in ("id", "severity", "title")}


# --- 示範資料 ---


def test_demo_goes_through_the_real_pipeline(client, database, admin):
    async def seed(session):
        redis = create_redis(database.settings)
        try:
            return await seed_demo(session, redis, database.settings)
        finally:
            await redis.aclose()

    assert database.run(seed) > 5_000
    events = items(client, admin, "events", page_size=100)
    expected = {f"AUTH-00{n}" for n in (1, 2, 3, 4)} | {f"WEB-00{n}" for n in (1, 2, 3)}
    assert {event["rule_id"] for event in events} == expected | {"NET-001", "ML-001"}
    assert any(event["detector"] == "hybrid" for event in events)
    assert not any((e["source_ip"] or "").startswith("192.0.2.") for e in events)
    assert database.run(seed) == 0
    assert client.get("/api/v1/logs", headers=admin).json()["total"] == count(database, LogEntry)


# --- 效能：docs/requirements.md 要求 50,000 行在 60 秒內完成 ---


def test_fifty_thousand_lines(client, admin):
    lines = [
        web_line(START + timedelta(seconds=n / 20), f"192.0.2.{n % 200}") for n in range(50_000)
    ]
    started = time.perf_counter()
    response = upload(client, admin, lines, source_type="web")
    elapsed = time.perf_counter() - started
    print(f"50,000 lines: {elapsed:.1f}s")
    assert response.json()["status"] == "completed"
    assert elapsed < 60
