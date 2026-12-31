import uuid
from datetime import datetime
from typing import Annotated, Any
from zoneinfo import ZoneInfo

from pydantic import AliasChoices, Field

from app.core.enums import BatchStatus, EntityType, Severity, SourceType
from app.schemas.common import OrmModel, StrictModel
from app.schemas.user import UserBrief

MAX_BATCH_LINES = 5_000


class LogBatchCreate(StrictModel):
    source_type: SourceType
    timezone: ZoneInfo = ZoneInfo("UTC")
    lines: Annotated[list[str], Field(min_length=1, max_length=MAX_BATCH_LINES)]


class BatchRead(OrmModel):
    id: uuid.UUID
    source_type: SourceType
    filename: str | None
    status: BatchStatus
    accepted_count: int
    rejected_count: int
    error_samples: list[dict[str, Any]]
    created_by: UserBrief | None = Field(validation_alias=AliasChoices("creator", "created_by"))
    created_at: datetime
    completed_at: datetime | None


class DetectionSummary(OrmModel):
    event_count: int
    new_alert_count: int
    model_version: str | None = Field(description="null 代表沒有基準模型，只執行規則")


class BatchResult(BatchRead):
    detection: DetectionSummary | None = Field(description="null 代表偵測失敗，可重新執行")


class EntityRiskRead(OrmModel):
    entity_type: EntityType
    entity_value: str
    score: int
    severity: Severity
    event_count: int
    last_seen: datetime
