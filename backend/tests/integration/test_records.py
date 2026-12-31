from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from app.models import Alert, EventLog, IngestBatch, LogEntry

LOGS = "/api/v1/logs"


@pytest.fixture
def seeded(database):
    now = datetime.now(UTC)

    async def insert(session):
        batch = IngestBatch(source_type="ssh", accepted_count=40)
        session.add(batch)
        await session.flush()
        for n in range(40):
            message = f"Failed password for root from 203.0.113.24 port {n}"
            session.add(
                LogEntry(
                    batch_id=batch.id,
                    occurred_at=now - timedelta(minutes=n),
                    source_type="ssh",
                    category="auth",
                    action="login",
                    outcome="failure",
                    source_ip="203.0.113.24",
                    username="root",
                    message=message,
                    raw=message,
                )
            )

    database.run(insert)
    return database


def test_log_filters_and_pagination(client, seeded, user):
    query = f"{LOGS}?source_type=ssh&outcome=failure&source_ip=203.0.113.24&page_size=10"
    page = client.get(query, headers=user).json()
    assert len(page["items"]) == 10
    assert page["total"] >= 30
    assert {item["source_ip"] for item in page["items"]} == {"203.0.113.24"}
    times = [item["occurred_at"] for item in page["items"]]
    assert times == sorted(times, reverse=True)
    following = client.get(f"{query}&page=2", headers=user).json()["items"]
    assert not {i["id"] for i in following} & {i["id"] for i in page["items"]}
    detail = client.get(f"{LOGS}/{page['items'][0]['id']}", headers=user)
    assert detail.json() == page["items"][0]


def test_time_range_includes_start_and_excludes_end(client, seeded, user):
    newest = client.get(f"{LOGS}?page_size=1", headers=user).json()["items"][0]["occurred_at"]
    params = {"from": newest}
    assert client.get(LOGS, headers=user, params=params).json()["total"] == 1
    params = {"from": newest, "to": newest}
    assert client.get(LOGS, headers=user, params=params).json()["total"] == 0


def test_search_treats_wildcards_as_plain_text(client, seeded, user):
    assert client.get(LOGS, headers=user, params={"q": "%"}).json()["total"] == 0
    assert client.get(LOGS, headers=user, params={"q": "FAILED PASS"}).json()["total"] > 0


@pytest.mark.parametrize(
    ("params", "status"),
    [
        ({"page_size": 101}, 422),
        ({"page": 0}, 422),
        ({"source_ip": "999.1.1.1"}, 422),
        ({"from": "2026-01-01T00:00:00"}, 422),
        ({"source_type": "unknown"}, 422),
        ({"q": "\x00"}, 400),
    ],
)
def test_invalid_filters_are_rejected(client, user, params, status):
    response = client.get(LOGS, headers=user, params=params)
    assert response.status_code == status
    assert response.json()["error"]["request_id"] == response.headers["X-Request-ID"]


def test_event_severity_and_evidence(client, seeded, user):
    for score in (39, 40, 70, 90):
        seeded.add_alert(risk_score=score, last_seen=datetime.now(UTC))
    items = client.get("/api/v1/events", headers=user).json()["items"]
    assert {i["risk_score"]: i["severity"] for i in items} == {
        39: "low",
        40: "medium",
        70: "high",
        90: "critical",
    }
    filtered = client.get("/api/v1/events?severity=high&severity=critical", headers=user).json()
    assert filtered["total"] == 2

    async def link(session):
        event_id = await session.scalar(select(Alert.event_id).limit(1))
        log_ids = (await session.scalars(select(LogEntry.id).limit(3))).all()
        session.add_all(EventLog(event_id=event_id, log_id=log_id) for log_id in log_ids)
        return str(event_id)

    event_id = seeded.run(link)
    assert client.get(f"/api/v1/events/{event_id}", headers=user).json()["id"] == event_id
    evidence = client.get(f"/api/v1/events/{event_id}/logs", headers=user).json()
    assert evidence["total"] == 3
