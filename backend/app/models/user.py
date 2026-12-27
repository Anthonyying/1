import uuid
from datetime import datetime

from sqlalchemy import CheckConstraint, ForeignKey, Index, text, true
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.enums import AuditOutcome, RoleName
from app.models.base import (
    Base,
    CreatedAt,
    IpAddress,
    JsonObject,
    SmallInt,
    UpdatedAt,
    UuidPk,
    one_of,
)


class Role(Base):
    __tablename__ = "roles"
    __table_args__ = (one_of("name", RoleName),)

    id: Mapped[SmallInt] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(unique=True)
    description: Mapped[str]


class User(Base):
    __tablename__ = "users"
    __table_args__ = (CheckConstraint("username = lower(username)"),)

    id: Mapped[UuidPk]
    username: Mapped[str] = mapped_column(unique=True)
    display_name: Mapped[str]
    password_hash: Mapped[str]
    role_id: Mapped[SmallInt] = mapped_column(ForeignKey("roles.id"))
    is_active: Mapped[bool] = mapped_column(default=True, server_default=true())
    token_valid_after: Mapped[datetime]
    last_login_at: Mapped[datetime | None]
    created_at: Mapped[CreatedAt]
    updated_at: Mapped[UpdatedAt]

    role: Mapped[Role] = relationship(lazy="joined", innerjoin=True)


class AuditLog(Base):
    """操作審計紀錄。資料庫觸發器會拒絕 UPDATE、DELETE 與 TRUNCATE。"""

    __tablename__ = "audit_logs"

    id: Mapped[UuidPk]
    actor_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    action: Mapped[str]
    target_type: Mapped[str | None]
    target_id: Mapped[str | None]
    outcome: Mapped[str]
    ip_address: Mapped[IpAddress | None]
    request_id: Mapped[str | None]
    details: Mapped[JsonObject]
    created_at: Mapped[CreatedAt]

    actor: Mapped[User | None] = relationship()

    __table_args__ = (
        one_of("outcome", AuditOutcome),
        Index("ix_audit_logs_created_at", text("created_at DESC")),
        Index("ix_audit_logs_actor_id", "actor_id", text("created_at DESC")),
    )
