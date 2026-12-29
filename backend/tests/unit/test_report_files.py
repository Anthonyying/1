"""PDF 與 CSV 轉換。日誌內容由攻擊者控制，因此著重惡意與極端的輸入。"""

import csv
import io
from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo

import pytest

from app.core.enums import ReportType
from app.reports import content as build
from app.reports.csv_export import render_csv
from app.reports.pdf import _nice_ceiling, _text, render_pdf
from app.schemas.report import ReportContent, ReportDocument, ReportMetric

START = datetime(2026, 12, 27, 16, tzinfo=UTC)


def event(**changes):
    return {
        "severity": "high",
        "risk_score": 80,
        "event_type": "brute_force",
        "title": "SSH 暴力破解",
        "reasons": "5 分鐘內登入失敗 42 次",
        "source_ip": "203.0.113.5",
        "username": "root",
        "last_seen": START,
        "status": "open",
    } | changes


def document(*sections):
    content = ReportContent(
        timezone="Asia/Taipei",
        summary="摘要",
        metrics=[ReportMetric(label="安全事件", value=1234)],
        sections=list(sections),
    )
    return ReportDocument(
        title="威脅分析報告 2026-12-28",
        period_start=START,
        period_end=START + timedelta(days=1),
        created_by="分析師",
        created_at=START,
        content=content,
    )


def csv_rows(report):
    return list(csv.reader(io.StringIO(render_csv(report).decode("utf-8-sig"))))


@pytest.mark.parametrize("value", ["=cmd()", "+1", "-1", "@SUM(A1)", "\t=1", "\r=1"])
def test_csv_neutralizes_formulas(value):
    lines = csv_rows(document(build.event_section("事件", [event(username=value)], 1)))
    assert any(f"'{value}" in line for line in lines)
    assert not any(value in line for line in lines)


def test_csv_uses_labels_local_time_and_raw_numbers():
    traffic = build.traffic_section([{"ts": START, "bytes_in": 2048, "bytes_out": 0}])
    lines = csv_rows(document(traffic, build.event_section("事件", [event()], 1)))
    assert ["安全事件", "1234"] in lines
    assert ["時間", "流入（位元組）", "流出（位元組）"] in lines
    assert ["2026-12-28 00:00:00", "2048", "0"] in lines
    assert ["高", "80", "SSH 暴力破解", "暴力破解"] == next(x for x in lines if x[:1] == ["高"])[:4]


@pytest.mark.parametrize(
    "value",
    [
        '<img src="file:///etc/passwd"/>',
        "<b>沒有結尾",
        "</para><para>",
        "&amp;&#x41;&",
        "\x00\x1b[31m\u202e反向",
        "A" * 100_000,
        "很長的中文" * 20_000,
        "x\n" * 5_000,
        "😀🧑‍💻 مرحبا ไทย",
    ],
)
def test_pdf_survives_hostile_text(value):
    row = event(title=value, reasons=value, username=value, source_ip="2001:db8:" + "ffff:" * 6)
    section = build.event_section("事件", [row] * 3, 3, reasons=True)
    assert render_pdf(document(section)).startswith(b"%PDF-")


def test_pdf_text_is_escaped_and_loses_control_characters():
    assert _text('<img src="x"/>&') == '&lt;img src="x"/&gt;&amp;'
    assert _text("a\x00\u202eb\nc") == "ab<br/>c"


@pytest.mark.parametrize("count", [1, 2, 31, 168])
def test_pdf_draws_charts_of_any_length(count):
    points = [
        {"ts": START + timedelta(hours=n), "failure": n, "success": 1, "anomalous": 0}
        | {"low": 1, "medium": 0, "high": n, "critical": 0, "bytes_in": n * 10**9, "bytes_out": 1}
        for n in range(count)
    ]
    sections = (
        build.login_trend_section(points),
        build.severity_trend_section(points),
        build.traffic_section(points),
    )
    assert render_pdf(document(*sections)).startswith(b"%PDF-")


def test_long_trends_are_summed_per_day():
    points = [
        {"ts": START + timedelta(hours=n), "bytes_in": 1, "bytes_out": n} for n in range(24 * 7 - 1)
    ]
    section = build.traffic_section(points)
    assert [row["bytes_in"] for row in section.rows] == [24] * 6 + [23]
    assert sum(row["bytes_out"] for row in section.rows) == sum(p["bytes_out"] for p in points)
    assert section.note == "每日合計"
    assert len(build.traffic_section(points[:24]).rows) == 24


@pytest.mark.parametrize(
    ("value", "ceiling"), [(0, 2), (1, 2), (3, 4), (10, 10), (11, 20), (950, 1000)]
)
def test_axis_ends_on_a_readable_number(value, ceiling):
    assert _nice_ceiling(value) == ceiling


def test_long_text_is_cut_and_truncated_lists_say_so():
    section = build.event_section("事件", [event(title="x" * 5000)], 250)
    assert len(section.rows[0]["title"]) == build.MAX_TEXT + 1
    assert "共 250 個" in section.note


def test_title_of_a_period_ending_at_midnight_uses_the_last_full_day():
    end = START + timedelta(days=7)
    title = build.title_for(ReportType.THREAT, START, end, ZoneInfo("Asia/Taipei"))
    assert title == "威脅分析報告 2026-12-28 至 2027-01-03"
