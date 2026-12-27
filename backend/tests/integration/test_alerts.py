import uuid

import pytest

ALERTS = "/api/v1/alerts"


@pytest.fixture
def alert_url(client, database):
    return f"{ALERTS}/{database.add_alert()}"


def _patch(client, headers, url, **body):
    return client.patch(url, headers=headers, json=body)


def test_alert_includes_its_event_summary(client, user, alert_url):
    body = client.get(alert_url, headers=user).json()
    assert body["severity"] == "high"
    assert body["title"] == "SSH 暴力破解"
    assert body["source_ip"] == "203.0.113.5"
    assert body["reasons"][0]["threshold"] == 5
    assert (body["status"], body["is_false_positive"], body["assignee"]) == ("open", False, None)


def test_status_workflow_is_enforced_and_recorded(client, admin, user, alert_url):
    assert _patch(client, user, alert_url, status="closed").status_code == 409
    assert _patch(client, user, alert_url, status="investigating").status_code == 200
    resolved = _patch(client, user, alert_url, status="resolved").json()
    assert resolved["resolved_at"] is not None
    closed = _patch(client, user, alert_url, status="closed").json()
    assert closed["resolved_at"] == resolved["resolved_at"]
    assert _patch(client, user, alert_url, status="investigating").status_code == 403
    reopened = _patch(client, admin, alert_url, status="investigating").json()
    assert reopened["resolved_at"] is None

    notes = client.get(f"{alert_url}/notes", headers=user).json()
    assert [(n["old_value"], n["new_value"]) for n in notes] == [
        ("open", "investigating"),
        ("investigating", "resolved"),
        ("resolved", "closed"),
        ("closed", "investigating"),
    ]
    assert notes[0]["author"]["display_name"] == "分析師"


def test_false_positive_closes_and_unmarking_reopens(client, user, alert_url):
    url = f"{alert_url}/false-positive"
    marked = client.put(url, headers=user, json={"value": True, "reason": "內部掃描"}).json()
    assert (marked["status"], marked["is_false_positive"]) == ("closed", True)
    assert _patch(client, user, alert_url, status="investigating").status_code == 409
    cleared = client.put(url, headers=user, json={"value": False, "reason": "判斷錯誤"}).json()
    assert (cleared["status"], cleared["is_false_positive"]) == ("investigating", False)
    notes = client.get(f"{alert_url}/notes", headers=user).json()
    assert [(n["kind"], n["body"], n["new_value"]) for n in notes] == [
        ("false_positive", "內部掃描", "true"),
        ("false_positive", "判斷錯誤", "false"),
    ]
    assert client.put(url, headers=user, json={"value": True, "reason": " "}).status_code == 422


def test_assignment(client, admin, user, alert_url):
    people = client.get("/api/v1/users/assignable", headers=user).json()
    analyst = next(p for p in people if p["display_name"] == "分析師")
    assigned = _patch(client, user, alert_url, assignee_id=analyst["id"]).json()
    assert assigned["assignee"] == analyst
    found = client.get(f"{ALERTS}?assignee_id={analyst['id']}", headers=user).json()
    assert found["total"] == 1
    # 只改狀態時不可動到指派
    assert _patch(client, user, alert_url, status="resolved").json()["assignee"] == analyst
    assert _patch(client, user, alert_url, assignee_id=None).json()["assignee"] is None
    assert _patch(client, user, alert_url, assignee_id=str(uuid.uuid4())).status_code == 400
    client.patch(f"/api/v1/users/{analyst['id']}", headers=admin, json={"is_active": False})
    assert _patch(client, admin, alert_url, assignee_id=analyst["id"]).status_code == 400


def test_notes(client, user, alert_url):
    created = client.post(f"{alert_url}/notes", headers=user, json={"body": " 已聯絡負責人 "})
    assert created.status_code == 201
    assert created.json()["body"] == "已聯絡負責人"
    assert client.get(f"{alert_url}/notes", headers=user).json() == [created.json()]
    missing = f"{ALERTS}/{uuid.uuid4()}/notes"
    assert client.get(missing, headers=user).status_code == 404
    assert client.post(missing, headers=user, json={"body": "x"}).status_code == 404


def test_rejected_change_leaves_no_trace(client, admin, user, alert_url):
    response = _patch(client, user, alert_url, status="resolved", assignee_id=str(uuid.uuid4()))
    assert response.status_code == 400
    assert client.get(alert_url, headers=user).json()["status"] == "open"
    assert client.get(f"{alert_url}/notes", headers=user).json() == []
    audit = client.get("/api/v1/audit-logs?action=alert.update", headers=admin).json()
    assert audit["total"] == 0


def test_search_filter_and_sort(client, database, user):
    low = database.add_alert(risk_score=45, title="少量失敗", source_ip="198.51.100.9")
    high = database.add_alert(risk_score=95, event_type="request_flood", rule_id="WEB-001")
    _patch(client, user, f"{ALERTS}/{low}", status="investigating")

    def ids(query):
        return [i["id"] for i in client.get(f"{ALERTS}?{query}", headers=user).json()["items"]]

    assert ids("sort=-risk_score") == [high, low]
    assert ids("sort=risk_score") == [low, high]
    assert ids("sort=status") == [high, low]
    assert ids("severity=critical") == [high]
    assert ids("event_type=request_flood") == [high]
    assert ids("status=investigating&status=resolved") == [low]
    assert ids("source_ip=198.51.100.9") == [low]
    assert ids("q=少量") == [low]
    assert ids("is_false_positive=true") == []
    assert client.get(f"{ALERTS}?sort=password", headers=user).status_code == 422
