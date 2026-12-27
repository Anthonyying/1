import uuid

import pytest

from app.ai.base import LLMError
from app.ai.factory import get_provider
from app.ai.mock import MockProvider

BASE = "/api/v1/ai"


def ask(client, question, **extra):
    return client.post(f"{BASE}/query", json={"question": question, **extra})


def test_requires_login(anonymous):
    assert ask(anonymous, "有哪些警報？").status_code == 401


def test_status_reports_mock_mode(client):
    status = client.get(f"{BASE}/status").json()
    assert status == {"provider": "mock", "model": "rules", "is_mock": True}


def test_answer_matches_the_database(client):
    body = ask(client, "過去 24 小時有哪些還沒處理的暴力破解？").json()
    assert body["is_mock"] is True
    assert body["filters"]["event_types"] == ["brute_force"]
    assert "**2**" in body["answer"]
    titles = [source["title"] for source in body["sources"]]
    assert titles == ["SSH 暴力破解後登入成功", "同一來源嘗試多個帳號"]
    assert len(body["event_ids"]) == 2


def test_filters_by_ip(client):
    body = ask(client, "198.51.100.77 最近做了什麼？").json()
    assert {source["title"] for source in body["sources"]} == {
        "帳號 alice 從新網段登入",
        "短時間大量請求",
    }


def test_ranks_ips_without_false_positives(client):
    answer = ask(client, "哪些來源 IP 風險最高？").json()["answer"]
    assert answer.index("203.0.113.24") < answer.index("198.51.100.77")
    assert "10.0.0.5" not in answer


def test_analysis_uses_the_event(client):
    event_id = ask(client, "過去 24 小時的嚴重事件").json()["event_ids"][0]
    body = client.post(f"{BASE}/events/{event_id}/analysis").json()
    assert "5 分鐘內登入失敗 42 次" in body["explanation"]
    assert "95" in body["risk_assessment"]
    assert body["recommendations"]


def test_unknown_event_is_not_found(client):
    response = client.post(f"{BASE}/events/{uuid.uuid4()}/analysis")
    assert (response.status_code, response.json()["error"]["code"]) == (404, "not_found")


@pytest.mark.parametrize("question", ["", "x" * 2001])
def test_rejects_bad_questions(client, question):
    assert ask(client, question).status_code == 422


def test_provider_failure_is_reported_not_replaced_by_mock(client, app):
    class Broken(MockProvider):
        def answer(self, *args):
            raise LLMError("連不上 AI 服務")

    app.dependency_overrides[get_provider] = Broken
    try:
        response = ask(client, "有哪些警報？")
    finally:
        app.dependency_overrides[get_provider] = MockProvider
    assert response.status_code == 502
    error = response.json()["error"]
    assert (error["code"], error["message"]) == ("llm_unavailable", "連不上 AI 服務")


def test_rate_limit(client):
    statuses = [ask(client, "什麼是暴力破解？").status_code for _ in range(11)]
    assert statuses == [200] * 10 + [429]
