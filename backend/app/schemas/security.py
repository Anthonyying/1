import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import AliasPath, BaseModel, Field, StringConstraints

from app.core.enums import (
    AlertStatus,
    Detector,
    EventType,
    LogCategory,
    LogOutcome,
    NoteKind,
    Severity,
    SourceType,
)
from app.schemas.common import IpString, OrmModel, StrictModel, TimeRange
from app.schemas.user import UserBrief

NoteText = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=5000)]
AlertSort = Literal[
    "created_at",
    "-created_at",
    "updated_at",
    "-updated_at",
    "last_seen",
    "-last_seen",
    "risk_score",
    "-risk_score",
    "status",
    "-status",
]


class LogFilter(TimeRange):
    source_type: SourceType | None = None
    category: LogCategory | None = None
    outcome: LogOutcome | None = None
    source_ip: IpString | None = None
    username: str | None = None
    q: str | None = None


class EventFilter(TimeRange):
    event_type: EventType | None = None
    severity: list[Severity] = []
    source_ip: IpString | None = None
    username: str | None = None
    q: str | None = None


class AlertFilter(EventFilter):
    status: list[AlertStatus] = []
    assignee_id: uuid.UUID | None = None
    is_false_positive: bool | None = None


class LogRead(OrmModel):
    id: uuid.UUID
    batch_id: uuid.UUID
    occurred_at: datetime
    ingested_at: datetime
    source_type: SourceType
    category: LogCategory
    action: str
    outcome: LogOutcome
    hostname: str | None
    source_ip: str | None
    dest_ip: str | None
    dest_port: int | None
    username: str | None
    http_method: str | None
    http_path: str | None
    http_status: int | None
    user_agent: str | None
    bytes_in: int | None
    bytes_out: int | None
    process: str | None
    event_code: str | None
    message: str
    raw: str
    attributes: dict[str, Any]


class ReasonRead(BaseModel):
    code: str
    description: str
    observed: float | str
    threshold: float | str | None = None


class EventRead(OrmModel):
    id: uuid.UUID
    event_type: EventType
    detector: Detector
    rule_id: str
    model_version: str | None
    title: str
    risk_score: int
    severity: Severity
    confidence: float
    source_ip: str | None
    username: str | None
    first_seen: datetime
    last_seen: datetime
    event_count: int
    reasons: list[ReasonRead]
    mitre_technique: str | None
    created_at: datetime
    updated_at: datetime


class AlertRead(OrmModel):
    """警報本身的欄位，加上所屬事件的摘要。"""

    id: uuid.UUID
    event_id: uuid.UUID
    status: AlertStatus
    is_false_positive: bool
    assignee: UserBrief | None
    created_at: datetime
    updated_at: datetime
    resolved_at: datetime | None

    event_type: EventType = Field(validation_alias=AliasPath("event", "event_type"))
    detector: Detector = Field(validation_alias=AliasPath("event", "detector"))
    rule_id: str = Field(validation_alias=AliasPath("event", "rule_id"))
    title: str = Field(validation_alias=AliasPath("event", "title"))
    severity: Severity = Field(validation_alias=AliasPath("event", "severity"))
    risk_score: int = Field(validation_alias=AliasPath("event", "risk_score"))
    confidence: float = Field(validation_alias=AliasPath("event", "confidence"))
    source_ip: str | None = Field(validation_alias=AliasPath("event", "source_ip"))
    username: str | None = Field(validation_alias=AliasPath("event", "username"))
    first_seen: datetime = Field(validation_alias=AliasPath("event", "first_seen"))
    last_seen: datetime = Field(validation_alias=AliasPath("event", "last_seen"))
    event_count: int = Field(validation_alias=AliasPath("event", "event_count"))
    reasons: list[ReasonRead] = Field(validation_alias=AliasPath("event", "reasons"))
    mitre_technique: str | None = Field(validation_alias=AliasPath("event", "mitre_technique"))


class AlertUpdate(StrictModel):
    """只更新請求中出現的欄位；assignee_id 傳 null 代表取消指派。"""

    status: AlertStatus | None = None
    assignee_id: uuid.UUID | None = None


class FalsePositiveUpdate(StrictModel):
    value: bool
    reason: NoteText


class NoteCreate(StrictModel):
    body: NoteText


class NoteRead(OrmModel):
    id: uuid.UUID
    kind: NoteKind
    body: str
    old_value: str | None
    new_value: str | None
    author: UserBrief | None
    created_at: datetime
