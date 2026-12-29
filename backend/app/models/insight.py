import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import CheckConstraint, ForeignKey, Index, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.enums import AnalysisKind, ReportType
from app.models.base import Base, CreatedAt, UuidPk, one_of
from app.models.user import User


class AiAnalysis(Base):
    __tablename__ = "ai_analyses"

    id: Mapped[UuidPk]
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    event_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("security_events.id", ondelete="CASCADE")
    )
    kind: Mapped[str]
    request: Mapped[dict[str, Any]] = mapped_column(JSONB)
    response: Mapped[dict[str, Any]] = mapped_column(JSONB)
    provider: Mapped[str]
    model: Mapped[str | None]
    created_at: Mapped[CreatedAt]

    __table_args__ = (
        one_of("kind", AnalysisKind),
        Index("ix_ai_analyses_event_id", "event_id", text("created_at DESC")),
    )


class Report(Base):
    __tablename__ = "reports"

    id: Mapped[UuidPk]
    report_type: Mapped[str]
    title: Mapped[str]
    period_start: Mapped[datetime]
    period_end: Mapped[datetime]
    data: Mapped[dict[str, Any]] = mapped_column(JSONB)
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[CreatedAt]

    creator: Mapped[User | None] = relationship()

    __table_args__ = (
        one_of("report_type", ReportType),
        CheckConstraint("period_start < period_end"),
        Index("ix_reports_created_at", text("created_at DESC")),
    )
