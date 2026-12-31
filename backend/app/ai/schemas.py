"""Data passed between the API, the database queries and the LLM providers."""

from datetime import datetime
from enum import StrEnum
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress

Severity = Literal["low", "medium", "high", "critical"]
Status = Literal["open", "investigating", "resolved", "closed"]


EventType = Literal[
    "brute_force",
    "anomalous_login",
    "suspicious_ip",
    "request_flood",
    "traffic_anomaly",
    "behavior_anomaly",
]


class Intent(StrEnum):
    ALERTS = "alerts"
    TOP_IPS = "top_ips"
    GUIDANCE = "guidance"


class QueryPlan(BaseModel):
    """What a question asks for. The only thing a provider can send towards the database.

    Every field is a closed list, a bounded number or a value bound as a SQL parameter,
    so neither a model nor a prompt injection can run a query of its own.
    """

    model_config = ConfigDict(extra="forbid")

    intent: Intent = Intent.ALERTS
    hours: int | None = Field(default=None, ge=1, le=24 * 365)
    severities: list[Severity] = Field(default_factory=list, max_length=4)
    statuses: list[Status] = Field(default_factory=list, max_length=4)
    event_types: list[EventType] = Field(default_factory=list, max_length=6)
    source_ip: IPvAnyAddress | None = None
    username: str | None = Field(default=None, max_length=150)


class EventFacts(BaseModel):
    """The part of an event and its alert that a provider may see."""

    event_id: str
    alert_id: str | None = None
    title: str
    event_type: str
    severity: Severity
    risk_score: int
    confidence: float | None = None
    status: Status | None = None
    is_false_positive: bool = False
    source_ip: str | None = None
    username: str | None = None
    first_seen: datetime
    last_seen: datetime
    event_count: int
    reasons: list[dict[str, Any]] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


class LogFacts(BaseModel):
    """The part of a log entry that a provider may see. The raw line repeats these fields."""

    model_config = ConfigDict(from_attributes=True)

    occurred_at: datetime
    source_type: str
    category: str
    action: str
    outcome: Literal["success", "failure", "unknown"]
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
    message: str


class IpRisk(BaseModel):
    source_ip: str
    event_count: int
    max_risk_score: int


class QueryResult(BaseModel):
    """Rows found for a plan. ``total`` counts every match, ``events`` holds only the top ones."""

    plan: QueryPlan
    total: int = 0
    by_severity: dict[Severity, int] = Field(default_factory=dict)
    events: list[EventFacts] = Field(default_factory=list)
    top_ips: list[IpRisk] = Field(default_factory=list)


class QueryAnswer(BaseModel):
    answer: str = Field(min_length=1)


class Analysis(BaseModel):
    summary: str = Field(min_length=1)
    explanation: str = Field(min_length=1)
    risk_assessment: str = Field(min_length=1)
    recommendations: list[str] = Field(min_length=1, max_length=10)


class Turn(BaseModel):
    role: Literal["user", "assistant"]
    content: str = Field(max_length=20_000)


class QueryRequest(BaseModel):
    question: str = Field(min_length=1, max_length=2_000)
    history: list[Turn] = Field(
        default_factory=list, max_length=10, description="同一段對話先前的內容"
    )


class LogAnalysisRequest(BaseModel):
    log_ids: list[UUID] = Field(min_length=1, max_length=50)


class AiStatus(BaseModel):
    provider: str
    model: str
    is_mock: bool


class AiSource(BaseModel):
    event_id: str
    alert_id: str | None
    title: str
    severity: Severity


class QueryResponse(AiStatus):
    answer: str
    filters: QueryPlan
    event_ids: list[str]
    sources: list[AiSource]


class AnalysisResponse(AiStatus, Analysis):
    pass
