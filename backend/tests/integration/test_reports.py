"""F7：報告數字必須與同一時間範圍的 API 查詢結果一致。"""

import csv
import io
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from app.core.enums import BatchStatus
from app.models import AuditLog, IngestBatch, LogEntry, Report
from app.services.reports import create_due_daily_reports
from tests.insights.seed import log, seed

URL = "/api/v1/reports"
TYPES = ("daily", "threat", "abnormal_login", "ip_risk")


@pytest.fixture
def now():
    return datetime.now(UTC)


@pytest.fixture
def seeded(database, now):
    database.run(lambda session: seed(session, now))
    return database


def body(kind, now, hours=24, **changes):
    start = now - timedelta(hours=hours)
    return {"type": kind, "from": start.isoformat(), "to": now.isoformat()} | changes


def create(client, headers, kind, now, **options):
    response = client.post(URL, headers=headers, json=body(kind, now, **options))
    assert response.status_code == 201, response.text
    return response.json()


def metrics(report):
    return {metric["label"]: metric["value"] for metric in report["metrics"]}


def rows(report, title):
    return next(section["rows"] for section in report["sections"] if section["title"] == title)


def test_daily_report_matches_the_dashboard(client, seeded, user, now):
    report = create(client, user, "daily", now)
    span = {"from": report["period_start"], "to": report["period_end"]}

    def dashboard(name):
        return client.get(f"/api/v1/dashboard/{name}", headers=user, params=span).json()

    summary = dashboard("summary")
    found = metrics(report)
    assert found["安全事件"] == summary["total_events"] == 5
    labels = {"critical": "嚴重", "high": "高", "medium": "中", "low": "低"}
    assert {k: found[f"{v}風險"] for k, v in labels.items()} == summary["by_severity"]
    assert found["產生報告時未解決的警報"] == summary["open_alerts"]
    assert found["日誌筆數"] == summary["log_count"] == 8
    assert found["登入失敗"] == 4
    assert [
        {"event_type": row["event_type"], "count": row["count"]} for row in rows(report, "威脅類型")
    ] == dashboard("threat-types")
    assert len(rows(report, "登入趨勢")) == len(dashboard("logins")["points"])
    trend = rows(report, "事件趨勢")
    assert {k: sum(row[k] for row in trend) for k in labels} == summary["by_severity"]
    titles = [row["title"] for row in rows(report, "風險最高的事件")]
    assert titles[0] == "SSH 暴力破解後登入成功"
    assert not [title for title in titles if title.startswith("誤報")]


def test_threat_report_counts_false_positives_separately(client, seeded, user, now):
    report = create(client, user, "threat", now)
    assert metrics(report)["標記為誤報（未計入）"] == 1
    assert metrics(report)["前一段期間的事件"] == 1
    assert {row["rule_id"] for row in rows(report, "偵測規則")} == {"AUTH-001", "AUTH-002"}
    assert {row["event_type"] for row in rows(report, "處置建議")} == {
        row["event_type"] for row in rows(report, "威脅類型")
    }


def test_abnormal_login_report(client, seeded, user, now):
    report = create(client, user, "abnormal_login", now)
    assert metrics(report) == {
        "異常登入事件": 1,
        "暴力破解事件": 2,
        "登入成功": 1,
        "登入失敗": 4,
        "登入失敗率": 80.0,
    }
    events = rows(report, "異常登入與暴力破解事件")
    assert {row["title"] for row in events} == {
        "SSH 暴力破解後登入成功",
        "同一來源嘗試多個帳號",
        "帳號 alice 從新網段登入",
    }


def test_failed_logins_are_ranked_by_ip_and_account(client, database, user, now):
    at = now - timedelta(hours=1)
    login = {"source_type": "ssh", "category": "auth", "action": "login"}

    async def add(session):
        batch = IngestBatch(source_type="ssh", status=BatchStatus.COMPLETED)
        session.add(batch)
        await session.flush()
        entries = [
            *(("203.0.113.9", name, "failure") for name in ("root", "root", "admin")),
            ("203.0.113.9", "root", "success"),
            ("10.0.0.8", "root", "failure"),
            ("10.0.0.7", "alice", "success"),
        ]
        for ip, name, outcome in entries:
            entry = log(at, source_ip=ip, username=name, outcome=outcome, **login)
            entry.batch_id = batch.id
            session.add(entry)

    database.run(add)
    report = create(client, user, "abnormal_login", now)
    fields = ("entity", "failures", "successes", "others")

    def table(title):
        return [tuple(row[key] for key in fields) for row in rows(report, title)]

    assert table("登入失敗最多的來源 IP") == [("203.0.113.9", 3, 1, 2), ("10.0.0.8", 1, 0, 1)]
    assert table("登入失敗最多的帳號") == [("root", 3, 1, 2), ("admin", 1, 0, 1)]
    assert report["warnings"] == []


def test_ip_risk_scores_decay_and_include_the_previous_week(client, database, user, now):
    half = {"risk_score": 50, "first_seen": now - timedelta(days=3)}
    day = timedelta(hours=24)
    database.add_alert(**half | {"source_ip": "198.51.100.1", "last_seen": now - day / 24})
    # 前一天的事件不在報告期間內，但仍會提高分數
    old = now - 2 * day
    database.add_alert(**half | {"source_ip": "198.51.100.1", "last_seen": old})
    # 只有期間外的事件，不列入
    database.add_alert(**half | {"source_ip": "198.51.100.2", "last_seen": old})
    report = create(client, user, "ip_risk", now)
    (row,) = rows(report, "來源 IP 風險排名")
    expected = 100 * (1 - (1 - 0.5 * 0.5 ** (1 / 24)) * (1 - 0.5 * 0.25))
    assert (row["source_ip"], row["events"]) == ("198.51.100.1", 1)
    assert row["score"] == round(expected)
    assert metrics(report)["有安全事件的來源 IP"] == 1


def test_reasons_are_joined_into_one_sentence(client, database, user, now):
    reason = {"code": "x", "observed": 1, "threshold": 1}
    texts = ("登入失敗 20 次。", "隨後登入成功。")
    database.add_alert(reasons=[reason | {"description": text} for text in texts])
    report = create(client, user, "threat", now + timedelta(minutes=1))
    assert rows(report, "事件清單")[0]["reasons"] == "登入失敗 20 次；隨後登入成功"


def test_report_is_a_snapshot(client, seeded, user, now):
    report = create(client, user, "threat", now)
    seeded.add_alert(last_seen=now - timedelta(hours=1), first_seen=now - timedelta(hours=1))
    assert client.get(f"{URL}/{report['id']}", headers=user).json() == report
    assert metrics(create(client, user, "threat", now))["安全事件"] == 6


def test_warns_when_logs_are_not_analyzed_yet(client, seeded, user, now):
    assert "8 筆日誌尚未完成威脅偵測" in create(client, user, "daily", now)["warnings"][0]

    async def finish(session):
        (await session.scalars(select(IngestBatch))).one().status = BatchStatus.COMPLETED

    seeded.run(finish)
    assert create(client, user, "daily", now)["warnings"] == []


@pytest.mark.parametrize("kind", TYPES)
def test_download_both_formats(client, seeded, user, now, kind):
    report = create(client, user, kind, now, timezone="Asia/Taipei")
    url = f"{URL}/{report['id']}/download"
    pdf = client.get(url, headers=user)
    assert pdf.headers["content-type"] == "application/pdf"
    assert pdf.content.startswith(b"%PDF-")
    assert "attachment" in pdf.headers["content-disposition"]

    sheet = client.get(url, headers=user, params={"format": "csv"})
    lines = list(csv.reader(io.StringIO(sheet.content.decode("utf-8-sig"))))
    assert lines[0] == ["報告", report["title"]]
    for metric in report["metrics"]:
        assert any(
            line and line[0].startswith(metric["label"]) and line[1] == str(metric["value"])
            for line in lines
            if len(line) == 2
        )
    for section in report["sections"]:
        assert [section["title"]] in lines

    async def audited(session):
        query = select(AuditLog.details).where(AuditLog.action == "report.download")
        return [details["format"] for details in await session.scalars(query)]

    assert sorted(seeded.run(audited)) == ["csv", "pdf"]


def test_empty_period_still_produces_every_report(client, user, now):
    for kind in TYPES:
        report = create(client, user, kind, now)
        assert client.get(f"{URL}/{report['id']}/download", headers=user).status_code == 200
        assert "沒有" in report["summary"]


def test_list_filters_by_type_and_names_the_author(client, user, now):
    for kind in ("daily", "threat"):
        create(client, user, kind, now)
    page = client.get(URL, headers=user).json()
    assert (page["total"], page["items"][0]["type"]) == (2, "threat")
    assert page["items"][0]["created_by"]["display_name"] == "分析師"
    assert "sections" not in page["items"][0]
    assert client.get(URL, headers=user, params={"type": "daily"}).json()["total"] == 1


def test_title_uses_the_requested_time_zone(client, user):
    # 台北時間 2026-03-01 的整天
    period = {"from": "2026-02-28T16:00:00Z", "to": "2026-03-01T16:00:00Z"}
    for zone, expected in (("Asia/Taipei", "2026-03-01"), ("UTC", "2026-02-28 至 2026-03-01")):
        payload = {"type": "threat", "timezone": zone, **period}
        response = client.post(URL, headers=user, json=payload)
        assert response.json()["title"] == f"威脅分析報告 {expected}"


def test_end_in_the_future_becomes_now(client, user, now):
    changes = {"to": (now + timedelta(hours=5)).isoformat()}
    report = create(client, user, "threat", now, **changes)
    assert datetime.fromisoformat(report["period_end"]) < now + timedelta(minutes=1)


@pytest.mark.parametrize(
    ("changes", "status"),
    [
        ({"type": "threat", "hours": 24 * 32}, 400),
        ({"type": "daily", "hours": 48}, 400),
        ({"type": "threat", "hours": -1}, 400),
        ({"type": "unknown"}, 422),
        ({"timezone": "../etc/passwd"}, 422),
        ({"timezone": "Mars/Base"}, 422),
        ({"from": "2026-01-01T00:00:00"}, 422),
    ],
)
def test_invalid_requests_are_rejected(client, user, now, changes, status):
    changes = {"type": "daily"} | changes
    hours = changes.pop("hours", 24)
    payload = body(changes.pop("type"), now, hours, **changes)
    assert client.post(URL, headers=user, json=payload).status_code == status


def test_unknown_report_or_format(client, user, now):
    missing = f"{URL}/00000000-0000-0000-0000-000000000000"
    assert client.get(missing, headers=user).status_code == 404
    assert client.get(f"{missing}/download", headers=user).status_code == 404
    report = create(client, user, "daily", now)
    url = f"{URL}/{report['id']}/download?format=exe"
    assert client.get(url, headers=user).status_code == 422


def test_daily_reports_are_created_once_per_finished_day(database):
    settings = database.settings
    # 台北時間 12 月 28 日 00:30，尚未到產生報告的時間
    before = datetime(2026, 12, 27, 16, 30, tzinfo=UTC)

    def run(at):
        return database.run(lambda session: create_due_daily_reports(session, settings, at))

    assert run(before) == 0  # 還沒有任何日誌

    async def add_log(session):
        batch = IngestBatch(source_type="web")
        session.add(batch)
        await session.flush()
        entry = log(datetime(2026, 12, 26, 1, tzinfo=UTC))
        entry.batch_id = batch.id
        session.add(entry)

    database.run(add_log)
    assert run(before) == 1
    assert run(before) == 0
    assert run(before + timedelta(hours=1)) == 1

    async def stored(session):
        return list(await session.scalars(select(Report).order_by(Report.period_start)))

    first, second = database.run(stored)
    assert [first.title, second.title] == ["每日安全報告 2026-12-26", "每日安全報告 2026-12-27"]
    assert first.period_start == datetime(2026, 12, 25, 16, tzinfo=UTC)
    assert first.period_end == second.period_start
    assert first.created_by is None


def test_manual_report_does_not_replace_the_automatic_one(client, database, user, now):
    async def count(session):
        session.add(IngestBatch(source_type="web"))
        await session.flush()
        batch = await session.scalar(select(IngestBatch))
        for days in range(3):
            entry = log(now - timedelta(days=days + 1))
            entry.batch_id = batch.id
            session.add(entry)
        await session.flush()
        return len((await session.scalars(select(LogEntry))).all())

    assert database.run(count) == 3
    zone = database.settings.app_timezone
    midnight = now.astimezone(zone).replace(hour=0, minute=0, second=0, microsecond=0)
    create(client, user, "daily", midnight)
    run = create_due_daily_reports
    assert database.run(lambda session: run(session, database.settings, now)) >= 2
