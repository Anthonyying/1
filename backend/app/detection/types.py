"""解析器與偵測引擎共用的型別，定義見 docs/modules.md。"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from uuid import UUID


@dataclass(frozen=True, slots=True)
class NormalizedLog:
    id: UUID
    occurred_at: datetime
    source_type: str
    category: str
    action: str
    outcome: str
    message: str
    raw: str
    hostname: str | None = None
    source_ip: str | None = None
    dest_ip: str | None = None
    dest_port: int | None = None
    username: str | None = None
    http_method: str | None = None
    http_path: str | None = None
    http_status: int | None = None
    user_agent: str | None = None
    bytes_in: int | None = None
    bytes_out: int | None = None
    process: str | None = None
    event_code: str | None = None
    attributes: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.occurred_at.tzinfo is None:
            raise ValueError("occurred_at 必須帶有時區")
        object.__setattr__(self, "occurred_at", self.occurred_at.astimezone(UTC))

    @property
    def is_failed_login(self) -> bool:
        return self.action == "login" and self.outcome == "failure"

    @property
    def is_successful_login(self) -> bool:
        return self.action == "login" and self.outcome == "success"


@dataclass(frozen=True, slots=True)
class ParseError:
    line_number: int
    reason: str


@dataclass(frozen=True, slots=True)
class ParseResult:
    logs: list[NormalizedLog]
    errors: list[ParseError]


@dataclass(frozen=True, slots=True)
class Reason:
    code: str
    description: str
    observed: float | str
    threshold: float | str | None


@dataclass(frozen=True, slots=True)
class Detection:
    event_type: str
    detector: str
    rule_id: str
    title: str
    risk_score: int
    severity: str
    confidence: float
    source_ip: str | None
    username: str | None
    first_seen: datetime
    last_seen: datetime
    event_count: int
    reasons: list[Reason]
    mitre_technique: str | None
    dedup_key: str
    model_version: str | None
    log_ids: list[UUID]


def severity_for(risk_score: int) -> str:
    """分數與等級唯一的換算處，須與 security_events.severity 的產生欄位一致。"""
    if risk_score >= 90:
        return "critical"
    if risk_score >= 70:
        return "high"
    if risk_score >= 40:
        return "medium"
    return "low"
