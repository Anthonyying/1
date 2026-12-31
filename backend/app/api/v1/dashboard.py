"""儀表板統計。"""

from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query

from app.api.deps import DbSession, Period, get_current_user
from app.core.errors import AppError
from app.schemas.dashboard import (
    DashboardSummary,
    LoginTrend,
    ThreatType,
    TimelineItem,
    TrafficTrend,
)
from app.services import dashboard as service

router = APIRouter(
    prefix="/dashboard", tags=["dashboard"], dependencies=[Depends(get_current_user)]
)
MAX_RANGE = timedelta(days=366)


async def get_span(period: Period) -> tuple[datetime, datetime]:
    """預設為最近 24 小時。"""
    end = (period.end or datetime.now(UTC)).astimezone(UTC)
    start = (period.start or end - timedelta(hours=24)).astimezone(UTC)
    if not timedelta(0) < end - start <= MAX_RANGE:
        raise AppError(400, "bad_request", "結束時間必須晚於起始時間，且範圍不可超過 366 天")
    return start, end


Span = Annotated[tuple[datetime, datetime], Depends(get_span)]


@router.get("/summary", response_model=DashboardSummary, summary="事件、警報與日誌數量")
async def get_summary(db: DbSession, span: Span) -> Any:
    return await service.summary(db, *span)


@router.get("/traffic", response_model=TrafficTrend, summary="網路流量趨勢")
async def get_traffic(db: DbSession, span: Span) -> Any:
    return await service.traffic(db, *span)


@router.get("/logins", response_model=LoginTrend, summary="登入成功、失敗與異常趨勢")
async def get_logins(db: DbSession, span: Span) -> Any:
    return await service.logins(db, *span)


@router.get("/threat-types", response_model=list[ThreatType], summary="威脅類型分布")
async def get_threat_types(db: DbSession, span: Span) -> Any:
    return await service.threat_types(db, *span)


@router.get("/timeline", response_model=list[TimelineItem], summary="最近的安全事件")
async def get_timeline(
    db: DbSession, span: Span, limit: Annotated[int, Query(ge=1, le=500)] = 50
) -> Any:
    return await service.timeline(db, *span, limit)
