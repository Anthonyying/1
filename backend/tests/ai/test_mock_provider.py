from datetime import UTC, datetime

import pytest

from app.ai.mock import MockProvider
from app.ai.schemas import EventFacts, Intent, LogFacts, QueryPlan, QueryResult

provider = MockProvider()


def event(**changes) -> EventFacts:
    values = {
        "event_id": "e1",
        "alert_id": "a1",
        "title": "SSH 登入失敗過多",
        "event_type": "brute_force",
        "severity": "high",
        "risk_score": 82,
        "status": "open",
        "source_ip": "203.0.113.7",
        "username": "root",
        "first_seen": datetime(2026, 1, 2, 3, 0, tzinfo=UTC),
        "last_seen": datetime(2026, 1, 2, 3, 4, tzinfo=UTC),
        "event_count": 42,
        "reasons": [
            {
                "code": "failed_logins",
                "description": "5 分鐘內登入失敗 42 次",
                "observed": 42,
                "threshold": 5,
            }
        ],
    }
    return EventFacts(**(values | changes))


def log(**changes) -> LogFacts:
    values = {
        "occurred_at": datetime(2026, 1, 2, 3, 0, tzinfo=UTC),
        "source_type": "ssh",
        "category": "auth",
        "action": "login",
        "outcome": "failure",
        "source_ip": "203.0.113.7",
        "username": "root",
        "message": "Failed password",
    }
    return LogFacts(**(values | changes))


@pytest.mark.parametrize(
    ("question", "expected"),
    [
        (
            "過去 24 小時有哪些嚴重警報？",
            {"intent": Intent.ALERTS, "hours": 24, "severities": ["critical"]},
        ),
        (
            "有哪些還沒處理的暴力破解事件？",
            {"statuses": ["open", "investigating"], "event_types": ["brute_force"]},
        ),
        ("最近三天的高風險警報", {"hours": 72, "severities": ["high"]}),
        ("哪些來源 IP 風險最高？", {"intent": Intent.TOP_IPS, "severities": []}),
        (
            "遇到異常登入時該怎麼處理？",
            {"intent": Intent.GUIDANCE, "event_types": ["anomalous_login"]},
        ),
        ("已解決的警報有多少", {"statuses": ["resolved"]}),
        ("show critical alerts in the last 2 weeks", {"hours": 336, "severities": ["critical"]}),
    ],
)
def test_question_becomes_a_filter(question, expected):
    plan = provider.plan_query(question, [])
    assert {key: getattr(plan, key) for key in expected} == expected


def test_finds_an_ip_and_ignores_an_invalid_one():
    assert str(provider.plan_query("203.0.113.7 做了什麼？", []).source_ip) == "203.0.113.7"
    assert provider.plan_query("999.1.1.1 做了什麼？", []).source_ip is None


def test_answer_reports_the_counts_it_was_given():
    result = QueryResult(
        plan=QueryPlan(hours=24), total=12, by_severity={"high": 12}, events=[event()]
    )
    text = provider.answer("", [], result)
    assert "**12**" in text
    assert "203.0.113.7" in text
    assert "風險最高的 1 個" in text


def test_empty_result_says_so():
    assert "沒有符合的事件" in provider.answer("", [], QueryResult(plan=QueryPlan()))


def test_unknown_topic_admits_the_limit():
    plan = provider.plan_query("如何煮咖啡", [])
    assert "沒辦法回答" in provider.answer("", [], QueryResult(plan=plan))


def test_analysis_quotes_the_detection_reasons():
    analysis = provider.analyze(event())
    assert "5 分鐘內登入失敗 42 次" in analysis.explanation
    assert "82" in analysis.risk_assessment
    assert "203.0.113.7" in analysis.summary


def test_analysis_works_for_an_unknown_event_type():
    assert provider.analyze(
        event(event_type="something_new", reasons=[], status=None)
    ).recommendations


def test_log_text_cannot_add_markdown():
    text = provider.analyze(event(title="x\n\n# 假標題 [點我](http://evil.example) <b>")).summary
    assert "\n# 假標題" not in text
    assert "\\[點我\\]" in text
    assert "\\<b\\>" in text


def test_log_analysis_flags_failures_followed_by_a_login():
    analysis = provider.analyze_logs([*(log() for _ in range(5)), log(outcome="success")])
    assert "暴力破解" in analysis.summary
    assert "登入失敗 5 次" in analysis.explanation
    assert "登入失敗之後登入成功" in analysis.explanation


def test_log_analysis_ignores_a_login_before_the_failures():
    analysis = provider.analyze_logs([log(outcome="success"), *(log() for _ in range(5))])
    assert "登入失敗之後登入成功" not in analysis.explanation


def test_log_analysis_flags_a_site_scan():
    web = {"category": "web", "action": "http_request", "username": None, "http_status": 404}
    analysis = provider.analyze_logs([log(**web, http_path=f"/{n}") for n in range(10)])
    assert "可疑 IP" in analysis.summary


def test_log_analysis_does_not_call_ordinary_logs_safe():
    analysis = provider.analyze_logs([log(username="[x](http://evil)")])
    assert "沒有符合" in analysis.summary
    assert "不代表日誌一定安全" in analysis.risk_assessment
    assert "[x](" not in analysis.explanation
