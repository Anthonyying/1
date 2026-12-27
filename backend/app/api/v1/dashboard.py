"""Dashboard statistics."""

from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.ai.schemas import Severity, Status
from app.api.deps import require_permission
from app.db.session import get_db
from app.services import dashboard

router = APIRouter(
    prefix="/dashboard", tags=["dashboard"], dependencies=[Depends(require_permission("alerts:read"))]
)
Db = Annotated[Session, Depends(get_db)]
Hours = Annotated[int, Query(ge=1, le=24 * 30, description="統計最近幾小時")]


class Summary(BaseModel):
    hours: int
    alerts_total: int
    previous_total: int
    unresolved_total: int
    unresolved_critical: int
    by_severity: dict[Severity, int]
    logs_total: int
    generated_at: datetime


class TrafficPoint(BaseModel):
    time: datetime
    web_requests: int
    other_logs: int


class TrafficTrend(BaseModel):
    bucket_minutes: int
    points: list[TrafficPoint]


class LoginPoint(BaseModel):
    time: datetime
    failed: int
    succeeded: int


class LoginTrend(BaseModel):
    bucket_minutes: int
    points: list[LoginPoint]


class ThreatType(BaseModel):
    alert_type: str
    count: int


class TimelineItem(BaseModel):
    alert_id: str
    title: str
    alert_type: str
    severity: Severity
    status: Status
    source_ip: str | None
    occurred_at: datetime


class Timeline(BaseModel):
    start: datetime
    end: datetime
    total: int
    items: list[TimelineItem]


@router.get("/summary", response_model=Summary, summary="警報與日誌數量")
def get_summary(db: Db, hours: Hours = 24) -> Any:
    return dashboard.summary(db, hours)


@router.get("/traffic-trend", response_model=TrafficTrend, summary="日誌流量趨勢")
def get_traffic_trend(db: Db, hours: Hours = 24) -> Any:
    return dashboard.traffic_trend(db, hours)


@router.get("/login-trend", response_model=LoginTrend, summary="登入成功與失敗趨勢")
def get_login_trend(db: Db, hours: Hours = 24) -> Any:
    return dashboard.login_trend(db, hours)


@router.get("/threat-types", response_model=list[ThreatType], summary="威脅類型分布")
def get_threat_types(db: Db, hours: Hours = 24) -> Any:
    return dashboard.threat_types(db, hours)


@router.get("/timeline", response_model=Timeline, summary="安全事件時間軸")
def get_timeline(db: Db, hours: Hours = 24) -> Any:
    return dashboard.timeline(db, hours)
