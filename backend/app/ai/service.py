"""Connects questions to stored alerts: plan, query with fixed SQL, then answer."""

from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.ai.base import LLMProvider
from app.ai.schemas import (
    AiAnswer,
    AiSource,
    AlertFacts,
    ChatRequest,
    Intent,
    IpRisk,
    QueryPlan,
    QueryResult,
    Task,
)
from app.models import Alert, SecurityEvent

ALERT_LIMIT = 10
IP_LIMIT = 5


def to_facts(alert: Alert, event: SecurityEvent) -> AlertFacts:
    return AlertFacts(
        alert_id=str(alert.id),
        title=alert.title,
        description=event.description,
        alert_type=event.event_type,
        severity=alert.severity,
        status=alert.status,
        risk_score=float(event.risk_score),
        source_ip=str(event.source_ip) if event.source_ip else None,
        username=event.username,
        is_false_positive=alert.is_false_positive,
        evidence=event.evidence,
        created_at=alert.created_at,
    )


def run_plan(db: Session, plan: QueryPlan) -> QueryResult:
    if plan.intent is Intent.GUIDANCE:
        return QueryResult(plan=plan)

    conditions = [Alert.is_false_positive.is_(False)]
    if plan.hours:
        conditions.append(Alert.created_at >= datetime.now(UTC) - timedelta(hours=plan.hours))
    if plan.severities:
        conditions.append(Alert.severity.in_(plan.severities))
    if plan.statuses:
        conditions.append(Alert.status.in_(plan.statuses))
    if plan.alert_types:
        conditions.append(SecurityEvent.event_type.in_(plan.alert_types))
    if plan.source_ip:
        conditions.append(SecurityEvent.source_ip == str(plan.source_ip))
    if plan.username:
        conditions.append(SecurityEvent.username == plan.username)

    joined = Alert.event_id == SecurityEvent.id
    if plan.intent is Intent.TOP_IPS:
        top_score = func.max(SecurityEvent.risk_score)
        rows = db.execute(
            select(SecurityEvent.source_ip, func.count(), top_score)
            .join(Alert, joined)
            .where(*conditions, SecurityEvent.source_ip.is_not(None))
            .group_by(SecurityEvent.source_ip)
            .order_by(top_score.desc(), func.count().desc())
            .limit(IP_LIMIT)
        )
        ips = [IpRisk(source_ip=str(ip), alert_count=count, max_risk_score=float(score)) for ip, count, score in rows]
        return QueryResult(plan=plan, top_ips=ips)

    by_severity = dict(
        db.execute(
            select(Alert.severity, func.count()).join(SecurityEvent, joined).where(*conditions).group_by(Alert.severity)
        )
        .tuples()
        .all()
    )
    rows = db.execute(
        select(Alert, SecurityEvent)
        .join(SecurityEvent, joined)
        .where(*conditions)
        .order_by(SecurityEvent.risk_score.desc(), Alert.created_at.desc())
        .limit(ALERT_LIMIT)
    )
    return QueryResult(
        plan=plan,
        total=sum(by_severity.values()),
        by_severity=by_severity,
        alerts=[to_facts(alert, event) for alert, event in rows],
    )


def chat(db: Session, provider: LLMProvider, request: ChatRequest) -> AiAnswer:
    result = run_plan(db, provider.plan_query(request.message, request.history))
    db.rollback()  # Release the connection: a model can take many seconds to answer.
    return _wrap(provider, provider.answer(request.message, request.history, result), result.alerts)


def analyze(provider: LLMProvider, task: Task, alert: AlertFacts, notes: list[str]) -> AiAnswer:
    return _wrap(provider, provider.analyze(task, alert, notes), [])


def _wrap(provider: LLMProvider, answer: str, alerts: list[AlertFacts]) -> AiAnswer:
    return AiAnswer(
        provider=provider.name,
        model=provider.model,
        is_mock=provider.is_mock,
        answer=answer,
        sources=[AiSource(alert_id=a.alert_id, title=a.title, severity=a.severity) for a in alerts],
    )
