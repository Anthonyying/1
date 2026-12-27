from datetime import timedelta

import pytest

BASE = "/api/v1/dashboard"


@pytest.fixture
def span(now):
    return {"from": (now - timedelta(hours=24)).isoformat(), "to": now.isoformat()}


def test_requires_login(anonymous):
    assert anonymous.get(f"{BASE}/summary").status_code == 401


def test_summary_counts_genuine_events_only(client, span):
    assert client.get(f"{BASE}/summary", params=span).json() == {
        "total_events": 5,
        "previous_events": 1,
        "by_severity": {"critical": 1, "high": 2, "medium": 1, "low": 1},
        "open_alerts": 4,
        "open_critical_alerts": 1,
        "log_count": 8,
    }


def test_traffic_fills_empty_buckets_with_zero(client, span):
    body = client.get(f"{BASE}/traffic", params=span).json()
    assert body["interval"] == "1h"
    assert len(body["points"]) == 24
    busy = [point for point in body["points"] if point["requests"]]
    assert [(p["requests"], p["bytes_in"], p["bytes_out"]) for p in busy] == [(3, 300, 3000)]


def test_logins_separate_the_outcomes(client, span):
    points = client.get(f"{BASE}/logins", params=span).json()["points"]
    totals = {key: sum(p[key] for p in points) for key in ("success", "failure", "anomalous")}
    assert totals == {"success": 1, "failure": 4, "anomalous": 1}


def test_threat_types_are_ranked(client, span):
    rows = client.get(f"{BASE}/threat-types", params=span).json()
    assert rows[0] == {"event_type": "brute_force", "count": 2}
    assert "suspicious_ip" not in {row["event_type"] for row in rows}


def test_timeline_is_newest_first_and_marks_events_without_an_alert(client, span):
    rows = client.get(f"{BASE}/timeline", params=span).json()
    assert [row["title"] for row in rows][:2] == ["SSH 暴力破解後登入成功", "同一來源嘗試多個帳號"]
    assert [row["title"] for row in rows if row["alert_id"] is None] == ["輕微異常"]
    assert len(client.get(f"{BASE}/timeline", params=span | {"limit": 2}).json()) == 2


@pytest.mark.parametrize(
    ("hours", "interval", "count"), [(6, "5m", 72), (168, "1h", 168), (720, "1d", 30)]
)
def test_interval_follows_the_range(client, now, hours, interval, count):
    params = {"from": (now - timedelta(hours=hours)).isoformat(), "to": now.isoformat()}
    body = client.get(f"{BASE}/logins", params=params).json()
    assert (body["interval"], len(body["points"])) == (interval, count)


def test_rejects_a_reversed_or_huge_range(client, now):
    for start in (now + timedelta(hours=1), now - timedelta(days=400)):
        params = {"from": start.isoformat(), "to": now.isoformat()}
        response = client.get(f"{BASE}/summary", params=params)
        assert response.status_code == 400
        assert response.json()["error"]["code"] == "bad_request"
