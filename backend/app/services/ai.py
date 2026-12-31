"""Connects questions to stored events: plan, query with fixed SQL, answer, and keep a record."""

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from fastapi.concurrency import run_in_threadpool
from redis.asyncio import Redis
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.ai.base import LLMError, LLMProvider
from app.ai.redaction import redact
from app.ai.schemas import (
    AiSource,
    AnalysisResponse,
    EventFacts,
    Intent,
    IpRisk,
    LogFacts,
    QueryPlan,
    QueryRequest,
    QueryResponse,
    QueryResult,
)
from app.core.errors import AppError, not_found
from app.models import AiAnalysis, Alert, AlertNote, LogEntry, SecurityEvent

EVENT_LIMIT = 10
IP_LIMIT = 5
NOTE_LIMIT = 20
LOG_TEXT_LIMIT = 1_000
REQUESTS_PER_MINUTE = 10


def describe(provider: LLMProvider) -> dict[str, Any]:
    return {"provider": provider.name, "model": provider.model, "is_mock": provider.is_mock}


async def _limit_rate(redis: Redis, user_id: UUID) -> None:
    key = f"ai:requests:{user_id}"
    async with redis.pipeline(transaction=True) as pipe:
        pipe.incr(key)
        pipe.expire(key, 60, nx=True)
        used, _ = await pipe.execute()
    if used > REQUESTS_PER_MINUTE:
        retry_after = max(await redis.ttl(key), 1)
        raise AppError(
            429,
            "rate_limited",
            f"每分鐘最多使用 AI {REQUESTS_PER_MINUTE} 次，請在 {retry_after} 秒後再試",
            headers={"Retry-After": str(retry_after)},
        )


async def _ask[T](method: Callable[..., T], *args: Any) -> T:
    """Providers block, so they run in a thread."""
    try:
        return await run_in_threadpool(method, *args)
    except LLMError as error:
        raise AppError(502, "llm_unavailable", error.message) from error


def _facts(event: SecurityEvent, alert: Alert | None, notes: list[str] | None = None) -> EventFacts:
    return EventFacts(
        event_id=str(event.id),
        alert_id=str(alert.id) if alert else None,
        title=event.title,
        event_type=event.event_type,
        severity=event.severity,
        risk_score=event.risk_score,
        confidence=event.confidence,
        status=alert.status if alert else None,
        is_false_positive=alert.is_false_positive if alert else False,
        source_ip=str(event.source_ip) if event.source_ip else None,
        username=event.username,
        first_seen=event.first_seen,
        last_seen=event.last_seen,
        event_count=event.event_count,
        reasons=event.reasons,
        notes=notes or [],
    )


async def run_plan(db: AsyncSession, plan: QueryPlan) -> QueryResult:
    if plan.intent is Intent.GUIDANCE:
        return QueryResult(plan=plan)

    where = [or_(Alert.id.is_(None), Alert.is_false_positive.is_(False))]
    if plan.hours:
        where.append(SecurityEvent.last_seen >= datetime.now(UTC) - timedelta(hours=plan.hours))
    if plan.severities:
        where.append(SecurityEvent.severity.in_(plan.severities))
    if plan.statuses:
        where.append(Alert.status.in_(plan.statuses))
    if plan.event_types:
        where.append(SecurityEvent.event_type.in_(plan.event_types))
    if plan.source_ip:
        where.append(SecurityEvent.source_ip == str(plan.source_ip))
    if plan.username:
        where.append(SecurityEvent.username == plan.username)

    joined = Alert.event_id == SecurityEvent.id
    if plan.intent is Intent.TOP_IPS:
        top_score = func.max(SecurityEvent.risk_score)
        rows = await db.execute(
            select(SecurityEvent.source_ip, func.count(), top_score)
            .outerjoin(Alert, joined)
            .where(*where, SecurityEvent.source_ip.is_not(None))
            .group_by(SecurityEvent.source_ip)
            .order_by(top_score.desc(), func.count().desc(), SecurityEvent.source_ip)
            .limit(IP_LIMIT)
        )
        ips = [
            IpRisk(source_ip=str(ip), event_count=count, max_risk_score=score)
            for ip, count, score in rows
        ]
        return QueryResult(plan=plan, top_ips=ips)

    counts = await db.execute(
        select(SecurityEvent.severity, func.count())
        .outerjoin(Alert, joined)
        .where(*where)
        .group_by(SecurityEvent.severity)
    )
    by_severity = {severity: count for severity, count in counts}
    rows = await db.execute(
        select(SecurityEvent, Alert)
        .outerjoin(Alert, joined)
        .where(*where)
        .order_by(SecurityEvent.risk_score.desc(), SecurityEvent.last_seen.desc())
        .limit(EVENT_LIMIT)
    )
    return QueryResult(
        plan=plan,
        total=sum(by_severity.values()),
        by_severity=by_severity,
        events=[_facts(event, alert) for event, alert in rows],
    )


async def answer_question(
    db: AsyncSession, redis: Redis, provider: LLMProvider, user_id: UUID, request: QueryRequest
) -> QueryResponse:
    await _limit_rate(redis, user_id)
    await db.rollback()  # Release the connection while the model thinks.
    plan = await _ask(provider.plan_query, request.question, request.history)
    result = await run_plan(db, plan)
    await db.rollback()
    answer = await _ask(provider.answer, request.question, request.history, result)
    response = QueryResponse(
        **describe(provider),
        answer=answer,
        filters=plan,
        event_ids=[event.event_id for event in result.events],
        sources=[
            AiSource(
                event_id=event.event_id,
                alert_id=event.alert_id,
                title=event.title,
                severity=event.severity,
            )
            for event in result.events
        ],
    )
    await _record(db, provider, user_id, "query", None, {"question": request.question}, response)
    return response


async def analyze_event(
    db: AsyncSession, redis: Redis, provider: LLMProvider, user_id: UUID, event_id: UUID
) -> AnalysisResponse:
    await _limit_rate(redis, user_id)
    row = (
        await db.execute(
            select(SecurityEvent, Alert)
            .outerjoin(Alert, Alert.event_id == SecurityEvent.id)
            .where(SecurityEvent.id == event_id)
        )
    ).one_or_none()
    if row is None:
        raise not_found("安全事件")
    event, alert = row
    notes: list[str] = []
    if alert:
        found = await db.scalars(
            select(AlertNote.body)
            .where(AlertNote.alert_id == alert.id, AlertNote.kind == "note")
            .order_by(AlertNote.created_at.desc())
            .limit(NOTE_LIMIT)
        )
        notes = list(found)
    facts = _facts(event, alert, notes)
    await db.rollback()
    analysis = await _ask(provider.analyze, facts)
    response = AnalysisResponse(**describe(provider), **analysis.model_dump())
    await _record(db, provider, user_id, "event", event_id, {"event_id": str(event_id)}, response)
    return response


def _log_facts(entry: LogEntry) -> LogFacts:
    """Cut long fields so 50 entries fit. Mask first, because a cut could hide a match."""
    facts = LogFacts.model_validate(entry)
    texts = {
        name: redact(value)[:LOG_TEXT_LIMIT] for name, value in facts if isinstance(value, str)
    }
    return facts.model_copy(update=texts)


async def analyze_logs(
    db: AsyncSession, redis: Redis, provider: LLMProvider, user_id: UUID, log_ids: list[UUID]
) -> AnalysisResponse:
    await _limit_rate(redis, user_id)
    wanted = set(log_ids)
    entries = await db.scalars(
        select(LogEntry).where(LogEntry.id.in_(wanted)).order_by(LogEntry.occurred_at, LogEntry.id)
    )
    logs = [_log_facts(entry) for entry in entries]
    if len(logs) != len(wanted):
        raise not_found("部分選取的日誌")
    await db.rollback()
    analysis = await _ask(provider.analyze_logs, logs)
    response = AnalysisResponse(**describe(provider), **analysis.model_dump())
    request = {"log_ids": sorted(str(log_id) for log_id in wanted)}
    await _record(db, provider, user_id, "logs", None, request, response)
    return response


async def _record(
    db: AsyncSession,
    provider: LLMProvider,
    user_id: UUID,
    kind: str,
    event_id: UUID | None,
    request: dict[str, Any],
    response: QueryResponse | AnalysisResponse,
) -> None:
    db.add(
        AiAnalysis(
            user_id=user_id,
            event_id=event_id,
            kind=kind,
            request=request,
            response=response.model_dump(mode="json"),
            provider=provider.name,
            model=provider.model,
        )
    )
    await db.commit()
