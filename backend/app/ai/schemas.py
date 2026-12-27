"""Data passed between the API, the database queries and the LLM providers."""

from datetime import datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress

Severity = Literal["low", "medium", "high", "critical"]
Status = Literal["open", "investigating", "resolved", "closed"]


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
    alert_types: list[str] = Field(default_factory=list, max_length=10)
    source_ip: IPvAnyAddress | None = None
    username: str | None = Field(default=None, max_length=150)


class AlertFacts(BaseModel):
    """The part of an alert that a provider may see."""

    alert_id: str
    title: str
    description: str | None = None
    alert_type: str
    severity: Severity
    status: Status
    risk_score: float
    source_ip: str | None = None
    username: str | None = None
    is_false_positive: bool = False
    evidence: Any = None
    created_at: datetime


class IpRisk(BaseModel):
    source_ip: str
    alert_count: int
    max_risk_score: float


class QueryResult(BaseModel):
    """Rows found for a plan. ``total`` counts every match, ``alerts`` holds only the top ones."""

    plan: QueryPlan
    total: int = 0
    by_severity: dict[Severity, int] = Field(default_factory=dict)
    alerts: list[AlertFacts] = Field(default_factory=list)
    top_ips: list[IpRisk] = Field(default_factory=list)


class Task(StrEnum):
    EXPLAIN = "explain"
    RISK = "risk"
    REMEDIATION = "remediation"
    SUMMARY = "summary"


class ChatTurn(BaseModel):
    role: Literal["user", "assistant"]
    content: str = Field(max_length=20_000)


class ChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=2_000)
    history: list[ChatTurn] = Field(default_factory=list, max_length=10)


class AnalysisRequest(BaseModel):
    task: Task


class AiStatus(BaseModel):
    provider: str
    model: str
    is_mock: bool


class AiSource(BaseModel):
    alert_id: str
    title: str
    severity: Severity


class AiAnswer(AiStatus):
    answer: str
    sources: list[AiSource] = Field(default_factory=list)
