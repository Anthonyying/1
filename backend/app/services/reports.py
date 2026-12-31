"""報告的產生、查詢與下載。"""

import asyncio
import uuid
from collections.abc import Callable
from datetime import UTC, date, datetime, time, timedelta
from typing import Any, Literal
from zoneinfo import ZoneInfo

import structlog
from fastapi.concurrency import run_in_threadpool
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import defer, joinedload

from app.ai.knowledge import playbook_for
from app.core.config import Settings
from app.core.enums import EventType, ReportType
from app.core.errors import AppError, not_found
from app.models import LogEntry, Report
from app.reports import content as build
from app.reports.csv_export import render_csv
from app.reports.labels import EVENT_TYPE
from app.reports.pdf import render_pdf
from app.schemas.common import PageParams
from app.schemas.report import (
    ReportContent,
    ReportCreate,
    ReportDocument,
    ReportMetric,
    ReportSection,
    ValueType,
)
from app.schemas.user import CurrentUser
from app.services import dashboard
from app.services import report_queries as queries
from app.services.audit import RequestInfo, record_audit
from app.services.query import equals, paginate

log = structlog.get_logger(__name__)

# 多留一小時，讓跨越日光節約時間切換的整日範圍也能通過
DST_MARGIN = timedelta(hours=1)
MAX_RANGE = timedelta(days=31)
EVENT_LIMIT = 100
RANKING_LIMIT = 50
DAILY_LIMIT = 10
LOGIN_EVENTS = (EventType.ANOMALOUS_LOGIN, EventType.BRUTE_FORCE)
HIGH_RISK_SCORE = 70

BACKFILL_DAYS = 7
CHECK_INTERVAL_SECONDS = 600
# 避免同時執行的程序重複產生每日報告；數值本身沒有意義
DAILY_LOCK_KEY = 0x5E47_0001

Format = Literal["pdf", "csv"]
RENDERERS: dict[Format, tuple[Callable[[ReportDocument], bytes], str]] = {
    "pdf": (render_pdf, "application/pdf"),
    "csv": (render_csv, "text/csv; charset=utf-8"),
}

Parts = tuple[str, list[ReportMetric], list[ReportSection]]


def _advice(kinds: list[str]) -> list[ReportSection]:
    if not kinds:
        return []
    books = [(kind, playbook_for(kind)) for kind in kinds]
    return [build.advice_section((kind, (*book.contain, *book.prevent)) for kind, book in books)]


async def _ranked_ips(
    db: AsyncSession, start: datetime, end: datetime, limit: int
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """回傳全部 IP，以及補上日誌活動的前幾名。"""
    ips = await queries.ip_risks(db, start, end)
    top = ips[:limit]
    activity = await queries.ip_activity(db, start, end, [row["source_ip"] for row in top])
    nothing = {"failed_logins": 0, "requests": 0, "bytes_out": 0}
    return ips, [row | nothing | activity.get(row["source_ip"], {}) for row in top]


async def _daily(db: AsyncSession, start: datetime, end: datetime) -> Parts:
    summary = await dashboard.summary(db, start, end)
    logins = (await dashboard.logins(db, start, end))["points"]
    traffic = (await dashboard.traffic(db, start, end))["points"]
    alerts = await queries.alert_activity(db, start, end)
    events = await queries.top_events(db, start, end, DAILY_LIMIT)
    ips, top_ips = await _ranked_ips(db, start, end, DAILY_LIMIT)
    metrics = [
        *build.severity_metrics(summary),
        ReportMetric(label="新警報", value=alerts["created"]),
        ReportMetric(label="已解決警報", value=alerts["resolved"]),
        ReportMetric(label="產生報告時未解決的警報", value=summary["open_alerts"]),
        ReportMetric(label="登入失敗", value=sum(point["failure"] for point in logins)),
        ReportMetric(label="日誌筆數", value=summary["log_count"]),
    ]
    sections = [
        build.event_section("風險最高的事件", events, summary["total_events"]),
        build.severity_trend_section(await queries.severity_trend(db, start, end)),
        build.threat_type_section(await queries.by_type(db, start, end)),
        build.ip_section(top_ips, len(ips)),
        build.login_trend_section(logins),
        build.traffic_section(traffic),
    ]
    return build.overview(summary), metrics, sections


async def _threat(db: AsyncSession, start: datetime, end: datetime) -> Parts:
    summary = await dashboard.summary(db, start, end)
    types = await queries.by_type(db, start, end)
    events = await queries.top_events(db, start, end, EVENT_LIMIT)
    metrics = [
        *build.severity_metrics(summary),
        ReportMetric(label="前一段期間的事件", value=summary["previous_events"]),
        ReportMetric(
            label="標記為誤報（未計入）", value=await queries.false_positives(db, start, end)
        ),
    ]
    sections = [
        build.severity_trend_section(await queries.severity_trend(db, start, end)),
        build.threat_type_section(types),
        build.rule_section(await queries.by_rule(db, start, end)),
        *_advice([row["event_type"] for row in types]),
        build.event_section("事件清單", events, summary["total_events"], reasons=True),
    ]
    text = build.overview(summary)
    if types:
        name = EVENT_TYPE[types[0]["event_type"]]
        text += f"最常見的類型是{name}，共 {types[0]['count']:,} 個。"
    return text, metrics, sections


async def _abnormal_login(db: AsyncSession, start: datetime, end: datetime) -> Parts:
    logins = (await dashboard.logins(db, start, end))["points"]
    success, failure = (sum(point[key] for point in logins) for key in ("success", "failure"))
    counts = {row["event_type"]: row["count"] for row in await queries.by_type(db, start, end)}
    anomalous, brute_force = (counts.get(kind, 0) for kind in LOGIN_EVENTS)
    events = await queries.top_events(db, start, end, EVENT_LIMIT, LOGIN_EVENTS)
    ip, user = LogEntry.source_ip, LogEntry.username
    by_ip = await queries.failed_logins_by(db, start, end, ip, user, RANKING_LIMIT)
    by_user = await queries.failed_logins_by(db, start, end, user, ip, RANKING_LIMIT)
    total = success + failure
    rate = round(failure / total * 100, 1) if total else 0
    metrics = [
        ReportMetric(label="異常登入事件", value=anomalous),
        ReportMetric(label="暴力破解事件", value=brute_force),
        ReportMetric(label="登入成功", value=success),
        ReportMetric(label="登入失敗", value=failure),
        ReportMetric(label="登入失敗率", value=rate, type=ValueType.PERCENT),
    ]
    sections = [
        build.login_trend_section(logins),
        build.event_section(
            "異常登入與暴力破解事件", events, anomalous + brute_force, reasons=True
        ),
        build.failed_login_section("登入失敗最多的來源 IP", "來源 IP", "嘗試的帳號數", by_ip),
        build.failed_login_section("登入失敗最多的帳號", "帳號", "來源 IP 數", by_user),
        *_advice([kind for kind in LOGIN_EVENTS if counts.get(kind)]),
    ]
    text = (
        f"這段期間共有 {total:,} 次登入，其中 {failure:,} 次失敗（{rate}%）。"
        f"偵測到 {anomalous:,} 個異常登入事件與 {brute_force:,} 個暴力破解事件。"
        if total or anomalous or brute_force
        else "這段期間沒有登入紀錄，也沒有偵測到異常登入。"
    )
    return text, metrics, sections


async def _ip_risk(db: AsyncSession, start: datetime, end: datetime) -> Parts:
    ips, top = await _ranked_ips(db, start, end, RANKING_LIMIT)
    high = sum(row["score"] >= HIGH_RISK_SCORE for row in ips)
    count = sum(row["events"] for row in ips)
    metrics = [
        ReportMetric(label="有安全事件的來源 IP", value=len(ips)),
        ReportMetric(label=f"風險分數 {HIGH_RISK_SCORE} 以上的 IP", value=high),
        ReportMetric(label="這些 IP 的安全事件", value=count),
    ]
    events = await queries.top_events(db, start, end, EVENT_LIMIT, with_ip_only=True)
    sections = [
        build.ip_section(top, len(ips)),
        build.event_section("相關事件", events, count, reasons=True),
    ]
    text = "這段期間沒有來源 IP 觸發安全事件。"
    if ips:
        text = (
            f"這段期間有 {len(ips):,} 個來源 IP 觸發安全事件，其中 {high:,} 個風險分數達"
            f" {HIGH_RISK_SCORE} 以上。風險最高的是 {ips[0]['source_ip']}，{ips[0]['score']} 分。"
        )
    return text, metrics, sections


BUILDERS = {
    ReportType.DAILY: _daily,
    ReportType.THREAT: _threat,
    ReportType.ABNORMAL_LOGIN: _abnormal_login,
    ReportType.IP_RISK: _ip_risk,
}


async def _generate(
    db: AsyncSession,
    kind: ReportType,
    start: datetime,
    end: datetime,
    zone: ZoneInfo,
    info: RequestInfo,
    actor_id: uuid.UUID | None,
) -> Report:
    """彙整並儲存報告，與審計紀錄在同一個交易中提交。"""
    summary, metrics, sections = await BUILDERS[kind](db, start, end)
    warnings = []
    if pending := await queries.unanalyzed_logs(db, start, end):
        warnings.append(
            f"有 {pending:,} 筆日誌尚未完成威脅偵測，安全事件的數量可能偏低。"
            "偵測完成後請重新產生報告。"
        )
    data = ReportContent(
        timezone=zone.key, summary=summary, warnings=warnings, metrics=metrics, sections=sections
    )
    report = Report(
        report_type=kind,
        title=build.title_for(kind, start, end, zone),
        period_start=start,
        period_end=end,
        data=data.model_dump(mode="json"),
        created_by=actor_id,
    )
    db.add(report)
    await db.flush()
    record_audit(
        db,
        info,
        "report.create",
        actor_id=actor_id,
        target_type="report",
        target_id=report.id,
        details={"type": kind.value, "from": start.isoformat(), "to": end.isoformat()},
    )
    await db.commit()
    return await get_report(db, report.id)


async def _begin_snapshot(db: AsyncSession) -> None:
    """讓報告的所有查詢看到同一時間點的資料，否則匯入進行中時各區段的數字會不一致。"""
    await db.rollback()
    await db.connection(execution_options={"isolation_level": "REPEATABLE READ"})


def check_period(
    kind: ReportType, start: datetime, end: datetime, now: datetime
) -> tuple[datetime, datetime]:
    start, end = start.astimezone(UTC), min(end.astimezone(UTC), now)
    if start >= end:
        raise AppError(400, "bad_request", "起始時間必須早於結束時間，且不可晚於目前時間")
    if kind is ReportType.DAILY and end - start > timedelta(days=1) + DST_MARGIN:
        raise AppError(400, "bad_request", "每日安全報告的範圍不可超過一天")
    if end - start > MAX_RANGE + DST_MARGIN:
        raise AppError(400, "bad_request", f"報告範圍不可超過 {MAX_RANGE.days} 天")
    return start, end


async def create_report(
    db: AsyncSession, settings: Settings, info: RequestInfo, actor: CurrentUser, body: ReportCreate
) -> Report:
    start, end = check_period(body.type, body.start, body.end, datetime.now(UTC))
    await _begin_snapshot(db)
    zone = body.timezone or settings.app_timezone
    return await _generate(db, body.type, start, end, zone, info, actor.id)


async def list_reports(
    db: AsyncSession, page: PageParams, kind: ReportType | None
) -> dict[str, Any]:
    query = (
        select(Report)
        .options(joinedload(Report.creator), defer(Report.data))
        .where(*equals({Report.report_type: kind}))
    )
    return await paginate(db, query, page, Report.created_at.desc(), Report.id)


async def get_report(db: AsyncSession, report_id: uuid.UUID) -> Report:
    report = await db.scalar(
        select(Report).options(joinedload(Report.creator)).where(Report.id == report_id)
    )
    if report is None:
        raise not_found("報告")
    return report


async def download_report(
    db: AsyncSession, info: RequestInfo, actor: CurrentUser, report_id: uuid.UUID, format_: Format
) -> tuple[bytes, str, str]:
    """回傳檔案內容、媒體類型與檔名。"""
    report = await get_report(db, report_id)
    document = ReportDocument(
        title=report.title,
        period_start=report.period_start,
        period_end=report.period_end,
        created_by=report.creator.display_name if report.creator else "系統自動產生",
        created_at=report.created_at,
        content=ReportContent.model_validate(report.data),
    )
    filename = f"{report.title.replace(' ', '_')}.{format_}"
    await db.rollback()  # 轉換期間不占用資料庫連線
    render, media_type = RENDERERS[format_]
    file = await run_in_threadpool(render, document)
    record_audit(
        db,
        info,
        "report.download",
        actor_id=actor.id,
        target_type="report",
        target_id=report_id,
        details={"format": format_},
    )
    await db.commit()
    return file, media_type, filename


# 每日報告


def due_days(now: datetime, settings: Settings) -> list[date]:
    """已結束、應該有報告的日期，由舊到新。"""
    local = now.astimezone(settings.app_timezone)
    last = local.date() - timedelta(days=1 if local.hour >= settings.daily_report_hour else 2)
    return [last - timedelta(days=n) for n in reversed(range(BACKFILL_DAYS))]


async def create_due_daily_reports(db: AsyncSession, settings: Settings, now: datetime) -> int:
    """補上最近幾天缺少的每日報告，回傳新產生的數量。"""
    zone = settings.app_timezone
    created = 0
    for day in due_days(now, settings):
        start = datetime.combine(day, time(), zone).astimezone(UTC)
        end = datetime.combine(day + timedelta(days=1), time(), zone).astimezone(UTC)
        await _begin_snapshot(db)
        if not await db.scalar(select(func.pg_try_advisory_xact_lock(DAILY_LOCK_KEY))):
            break  # 另一個程序正在產生
        exists = select(Report.id).where(
            Report.report_type == ReportType.DAILY,
            Report.created_by.is_(None),
            Report.period_start == start,
        )
        # 還沒開始收集日誌的日子不產生空報告；開始之後，沒有日誌本身就是值得注意的事
        collecting = select(LogEntry.id).where(LogEntry.occurred_at < end)
        if await db.scalar(exists.limit(1)) or not await db.scalar(collecting.limit(1)):
            continue
        await _generate(db, ReportType.DAILY, start, end, zone, RequestInfo(), None)
        created += 1
    await db.rollback()
    return created


async def run_daily_reports(
    session_factory: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    """隨後端程序執行的背景工作。一次失敗不影響下一次檢查。"""
    while True:
        try:
            async with session_factory() as db:
                if created := await create_due_daily_reports(db, settings, datetime.now(UTC)):
                    log.info("daily_reports_created", count=created)
        except Exception as error:
            log.error("daily_report_failed", exc_info=error)
        await asyncio.sleep(CHECK_INTERVAL_SECONDS)
