import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import REAL, CheckConstraint, Computed, ForeignKey, Index, false, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.enums import AlertStatus, Detector, EntityType, EventType, NoteKind
from app.models.base import Base, CreatedAt, IpAddress, SmallInt, UpdatedAt, UuidPk, one_of
from app.models.user import User

SEVERITY_SQL = (
    "CASE WHEN risk_score >= 90 THEN 'critical' WHEN risk_score >= 70 THEN 'high' "
    "WHEN risk_score >= 40 THEN 'medium' ELSE 'low' END"
)


class SecurityEvent(Base):
    __tablename__ = "security_events"

    id: Mapped[UuidPk]
    dedup_key: Mapped[str] = mapped_column(unique=True)
    event_type: Mapped[str]
    detector: Mapped[str]
    rule_id: Mapped[str]
    model_version: Mapped[str | None]
    title: Mapped[str]
    risk_score: Mapped[SmallInt]
    # 由資料庫依 risk_score 計算，不可寫入
    severity: Mapped[str] = mapped_column(Computed(SEVERITY_SQL, persisted=True))
    confidence: Mapped[float] = mapped_column(REAL)
    source_ip: Mapped[IpAddress | None]
    username: Mapped[str | None]
    first_seen: Mapped[datetime]
    last_seen: Mapped[datetime]
    event_count: Mapped[int]
    reasons: Mapped[list[dict[str, Any]]] = mapped_column(JSONB)
    mitre_technique: Mapped[str | None]
    created_at: Mapped[CreatedAt]
    updated_at: Mapped[UpdatedAt]

    __table_args__ = (
        one_of("event_type", EventType),
        one_of("detector", Detector),
        CheckConstraint("risk_score BETWEEN 0 AND 100"),
        CheckConstraint("confidence BETWEEN 0 AND 1"),
        CheckConstraint("event_count > 0"),
        CheckConstraint("first_seen <= last_seen"),
        Index("ix_security_events_last_seen", text("last_seen DESC")),
        Index("ix_security_events_severity", "severity", text("last_seen DESC")),
        Index("ix_security_events_source_ip", "source_ip", text("last_seen DESC")),
        Index("ix_security_events_username", "username", text("last_seen DESC")),
    )


class EventLog(Base):
    """事件與證據日誌的關聯。"""

    __tablename__ = "event_logs"

    event_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("security_events.id", ondelete="CASCADE"), primary_key=True
    )
    log_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("log_entries.id", ondelete="CASCADE"), primary_key=True
    )

    __table_args__ = (Index("ix_event_logs_log_id", "log_id"),)


class Alert(Base):
    __tablename__ = "alerts"

    id: Mapped[UuidPk]
    event_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("security_events.id"), unique=True)
    status: Mapped[str] = mapped_column(default=AlertStatus.OPEN, server_default="open")
    is_false_positive: Mapped[bool] = mapped_column(default=False, server_default=false())
    assignee_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[CreatedAt]
    updated_at: Mapped[UpdatedAt]
    resolved_at: Mapped[datetime | None]

    event: Mapped[SecurityEvent] = relationship()
    assignee: Mapped[User | None] = relationship()

    __table_args__ = (
        one_of("status", AlertStatus),
        CheckConstraint("NOT is_false_positive OR status = 'closed'"),
        Index("ix_alerts_status", "status", text("created_at DESC")),
        Index("ix_alerts_assignee_id", "assignee_id"),
    )


class AlertNote(Base):
    """警報的完整處理紀錄：人工備註以及狀態、指派與誤報變更。"""

    __tablename__ = "alert_notes"

    id: Mapped[UuidPk]
    alert_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("alerts.id", ondelete="CASCADE"))
    author_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    kind: Mapped[str]
    body: Mapped[str] = mapped_column(default="", server_default="")
    old_value: Mapped[str | None]
    new_value: Mapped[str | None]
    created_at: Mapped[CreatedAt]

    author: Mapped[User | None] = relationship()

    __table_args__ = (
        one_of("kind", NoteKind),
        Index("ix_alert_notes_alert_id", "alert_id", "created_at"),
    )


class EntityRiskScore(Base):
    __tablename__ = "entity_risk_scores"

    entity_type: Mapped[str] = mapped_column(primary_key=True)
    entity_value: Mapped[str] = mapped_column(primary_key=True)
    score: Mapped[SmallInt]
    event_count: Mapped[int]
    last_seen: Mapped[datetime]
    computed_at: Mapped[CreatedAt]

    __table_args__ = (
        one_of("entity_type", EntityType),
        CheckConstraint("score BETWEEN 0 AND 100"),
        Index("ix_entity_risk_scores_score", "entity_type", text("score DESC")),
    )
