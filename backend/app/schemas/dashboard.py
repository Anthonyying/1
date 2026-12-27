from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel

from app.ai.schemas import Severity, Status

Interval = Literal["5m", "1h", "1d"]


class DashboardSummary(BaseModel):
    total_events: int
    previous_events: int
    by_severity: dict[Severity, int]
    open_alerts: int
    open_critical_alerts: int
    log_count: int


class TrafficPoint(BaseModel):
    ts: datetime
    requests: int
    bytes_in: int
    bytes_out: int


class TrafficTrend(BaseModel):
    interval: Interval
    points: list[TrafficPoint]


class LoginPoint(BaseModel):
    ts: datetime
    success: int
    failure: int
    anomalous: int


class LoginTrend(BaseModel):
    interval: Interval
    points: list[LoginPoint]


class ThreatType(BaseModel):
    event_type: str
    count: int


class TimelineItem(BaseModel):
    id: UUID
    alert_id: UUID | None
    alert_status: Status | None
    event_type: str
    title: str
    severity: Severity
    risk_score: int
    source_ip: str | None
    username: str | None
    last_seen: datetime
