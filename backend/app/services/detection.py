"""交易二：對一個批次執行偵測，寫入事件、證據、警報與風險分數。"""

import asyncio
import uuid
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from redis.asyncio import Redis
from sqlalchemy import func, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.enums import AlertStatus, BatchStatus, EntityType, NoteKind
from app.detection import Detection, detect, severity_for
from app.models import Alert, AlertNote, EventLog, IngestBatch, LogEntry, SecurityEvent
from app.services.baseline import detection_config, load_model
from app.services.log_loader import load_window
from app.services.realtime import MessageType, publish
from app.services.risk import refresh_cache

_LOCK_KEY = 0x53454E54  # "SENT"：所有偵測共用，使其依序執行
_MAX_GAP = timedelta(hours=2)
_MAX_SPAN = timedelta(days=1)


@dataclass
class Outcome:
    event_count: int = 0
    new_alert_count: int = 0
    model_version: str | None = None
    messages: list[tuple[MessageType, dict[str, Any]]] = field(default_factory=list)


def _intervals(hours: list[datetime]) -> list[tuple[datetime, datetime]]:
    """把有日誌的小時合併成區間，相隔太久或太長就分開。

    一個批次可能同時含有很舊與很新的日誌，不應因此載入中間的全部資料。
    """
    intervals: list[tuple[datetime, datetime]] = []
    for hour in hours:
        end = hour + timedelta(hours=1)
        if (
            intervals
            and hour - intervals[-1][1] <= _MAX_GAP
            and end - intervals[-1][0] <= _MAX_SPAN
        ):
            intervals[-1] = (intervals[-1][0], end)
        else:
            intervals.append((hour, end))
    return intervals


async def run_detection(
    db: AsyncSession, redis: Redis, settings: Settings, batch_id: uuid.UUID
) -> Outcome:
    """在單一交易內完成；提交後才發布即時訊息。"""
    await db.execute(select(func.pg_advisory_xact_lock(_LOCK_KEY)))
    now = datetime.now(UTC)
    config = detection_config(settings)
    model = await load_model(settings)
    outcome = Outcome(model_version=model.version if model else None)
    hour = func.date_trunc("hour", LogEntry.occurred_at, "UTC")
    hours = await db.scalars(
        select(hour).where(LogEntry.batch_id == batch_id).distinct().order_by(hour)
    )
    event_ids: set[uuid.UUID] = set()
    entities: dict[EntityType, set[str]] = {EntityType.IP: set(), EntityType.USER: set()}
    for start, end in _intervals(list(hours)):
        logs = await load_window(db, start, end)
        # scikit-learn 與規則都是 CPU 工作，不可阻塞 event loop
        found = await asyncio.to_thread(detect, logs, since=start, config=config, model=model)
        event_ids |= await _store(db, found, outcome)
        for detection in found:
            if detection.source_ip:
                entities[EntityType.IP].add(detection.source_ip)
            if detection.username:
                entities[EntityType.USER].add(detection.username)
    outcome.event_count = len(event_ids)
    await refresh_cache(db, entities, now)
    await db.execute(
        update(IngestBatch)
        .where(IngestBatch.id == batch_id)
        .values(status=BatchStatus.COMPLETED, completed_at=now)
    )
    await db.commit()
    for message_type, data in outcome.messages:
        await publish(redis, message_type, data)
    return outcome


async def _store(db: AsyncSession, found: list[Detection], outcome: Outcome) -> set[uuid.UUID]:
    if not found:
        return set()
    keys = [detection.dedup_key for detection in found]
    query = select(SecurityEvent).where(SecurityEvent.dedup_key.in_(keys))
    existing = {event.dedup_key: event for event in await db.scalars(query)}
    # 鎖定警報，避免與使用者同時變更狀態互相覆蓋
    query = select(Alert).where(Alert.event_id.in_([e.id for e in existing.values()]))
    alerts = {alert.event_id: alert for alert in await db.scalars(query.with_for_update())}
    links: list[dict[str, uuid.UUID]] = []
    stored: set[uuid.UUID] = set()
    for detection in found:
        event = existing.get(detection.dedup_key)
        if event is None:
            event = _create(db, detection, outcome)
        else:
            _merge(db, event, alerts.get(event.id), detection, outcome)
        stored.add(event.id)
        links += [{"event_id": event.id, "log_id": log_id} for log_id in detection.log_ids]
    await db.flush()
    await db.execute(insert(EventLog).on_conflict_do_nothing(), links)
    count = (
        select(func.count())
        .where(EventLog.event_id == SecurityEvent.id)
        .correlate(SecurityEvent)
        .scalar_subquery()
    )
    await db.execute(
        update(SecurityEvent)
        .where(SecurityEvent.id.in_(stored))
        .values(event_count=count)
        .execution_options(synchronize_session=False)
    )
    # 同一批次的下一個區間可能再次更新這些事件，必須重新讀取
    db.expire_all()
    return stored


def _create(db: AsyncSession, detection: Detection, outcome: Outcome) -> SecurityEvent:
    values = asdict(detection)
    del values["severity"], values["log_ids"]  # severity 由資料庫計算
    event = SecurityEvent(id=uuid.uuid4(), **values)
    alert = Alert(id=uuid.uuid4(), event_id=event.id)
    db.add(event)
    db.add(alert)
    outcome.new_alert_count += 1
    summary = {"severity": detection.severity, "title": detection.title}
    outcome.messages += [
        (
            "event.created",
            {"id": str(event.id), "event_type": detection.event_type, **summary},
        ),
        ("alert.created", {"id": str(alert.id), **summary}),
    ]
    return event


def _merge(
    db: AsyncSession,
    event: SecurityEvent,
    alert: Alert | None,
    detection: Detection,
    outcome: Outcome,
) -> None:
    """分數只升不降；內容採用分數較高或相同的最新結果，使標題與理由和分數一致。"""
    before = severity_for(event.risk_score)
    event.first_seen = min(event.first_seen, detection.first_seen)
    event.last_seen = max(event.last_seen, detection.last_seen)
    if detection.risk_score < event.risk_score:
        return
    for name in (
        "detector",
        "title",
        "risk_score",
        "confidence",
        "source_ip",
        "username",
        "mitre_technique",
        "model_version",
    ):
        setattr(event, name, getattr(detection, name))
    event.reasons = [asdict(reason) for reason in detection.reasons]
    if alert is None or detection.severity == before:
        return
    # 例如暴力破解的警報已結案，之後才匯入登入成功的日誌。誤報標記是人的判斷，予以保留。
    if alert.status in (AlertStatus.RESOLVED, AlertStatus.CLOSED) and not alert.is_false_positive:
        db.add(
            AlertNote(
                alert_id=alert.id,
                kind=NoteKind.STATUS_CHANGE,
                body=f"事件風險升高至 {detection.risk_score} 分，系統重新開啟警報。",
                old_value=alert.status,
                new_value=AlertStatus.INVESTIGATING.value,
            )
        )
        alert.status = AlertStatus.INVESTIGATING
        alert.resolved_at = None
    outcome.messages.append(
        (
            "alert.updated",
            {
                "id": str(alert.id),
                "status": str(alert.status),
                "is_false_positive": alert.is_false_positive,
            },
        )
    )
