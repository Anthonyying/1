import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import CHAR, BigInteger, CheckConstraint, ForeignKey, Index, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.enums import BatchStatus, LogCategory, LogOutcome, SourceType
from app.models.base import Base, CreatedAt, IpAddress, JsonObject, SmallInt, UuidPk, one_of
from app.models.user import User


class IngestBatch(Base):
    __tablename__ = "ingest_batches"
    __table_args__ = (
        one_of("source_type", SourceType),
        one_of("status", BatchStatus),
        CheckConstraint("accepted_count >= 0"),
        CheckConstraint("rejected_count >= 0"),
    )

    id: Mapped[UuidPk]
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    source_type: Mapped[str]
    filename: Mapped[str | None]
    content_sha256: Mapped[str | None] = mapped_column(CHAR(64), unique=True)
    status: Mapped[str] = mapped_column(default=BatchStatus.PENDING, server_default="pending")
    accepted_count: Mapped[int] = mapped_column(default=0, server_default=text("0"))
    rejected_count: Mapped[int] = mapped_column(default=0, server_default=text("0"))
    error_samples: Mapped[list[Any]] = mapped_column(
        JSONB, default=list, server_default=text("'[]'")
    )
    created_at: Mapped[CreatedAt]
    completed_at: Mapped[datetime | None]

    creator: Mapped[User | None] = relationship()


class LogEntry(Base):
    __tablename__ = "log_entries"

    id: Mapped[UuidPk]
    batch_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("ingest_batches.id"))
    occurred_at: Mapped[datetime]
    ingested_at: Mapped[CreatedAt]
    source_type: Mapped[str]
    category: Mapped[str]
    action: Mapped[str]
    outcome: Mapped[str]
    hostname: Mapped[str | None]
    source_ip: Mapped[IpAddress | None]
    dest_ip: Mapped[IpAddress | None]
    dest_port: Mapped[int | None]
    username: Mapped[str | None]
    http_method: Mapped[str | None]
    http_path: Mapped[str | None]
    http_status: Mapped[SmallInt | None]
    user_agent: Mapped[str | None]
    bytes_in: Mapped[int | None] = mapped_column(BigInteger)
    bytes_out: Mapped[int | None] = mapped_column(BigInteger)
    process: Mapped[str | None]
    event_code: Mapped[str | None]
    message: Mapped[str]
    raw: Mapped[str]
    attributes: Mapped[JsonObject]

    __table_args__ = (
        one_of("source_type", SourceType),
        one_of("category", LogCategory),
        one_of("outcome", LogOutcome),
        CheckConstraint("dest_port BETWEEN 0 AND 65535"),
        CheckConstraint("bytes_in >= 0"),
        CheckConstraint("bytes_out >= 0"),
        Index("ix_log_entries_occurred_at", text("occurred_at DESC")),
        Index("ix_log_entries_source_ip", "source_ip", text("occurred_at DESC")),
        Index("ix_log_entries_username", "username", text("occurred_at DESC")),
        Index("ix_log_entries_batch_id", "batch_id"),
        Index(
            "ix_log_entries_auth",
            text("occurred_at DESC"),
            postgresql_where=text("category = 'auth'"),
        ),
    )
