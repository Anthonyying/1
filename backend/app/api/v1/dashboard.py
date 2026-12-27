"""Dashboard statistics."""

from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, NamedTuple

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import AwareDatetime
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_user
from app.db.session import get_db
from app.schemas.dashboard import DashboardSummary, LoginTrend, ThreatType, TimelineItem, TrafficTrend
from app.services import dashboard

router = APIRouter(prefix="/dashboard", tags=["dashboard"], dependencies=[Depends(get_current_user)])
MAX_RANGE = timedelta(days=366)


class Period(NamedTuple):
    start: datetime
    end: datetime


def period(
    start: Annotated[AwareDatetime | None, Query(alias="from", description="起始時間（含），預設為 24 小時前")] = None,
    end: Annotated[AwareDatetime | None, Query(alias="to", description="結束時間（不含），預設為現在")] = None,
) -> Period:
    end = (end or datetime.now(UTC)).astimezone(UTC)
    start = (start or end - timedelta(hours=24)).astimezone(UTC)
    if not timedelta(0) < end - start <= MAX_RANGE:
        raise HTTPException(400, "結束時間必須晚於起始時間，且範圍不可超過 366 天")
    return Period(start, end)


Db = Annotated[AsyncSession, Depends(get_db)]
InPeriod = Annotated[Period, Depends(period)]


@router.get("/summary", response_model=DashboardSummary, summary="事件、警報與日誌數量")
async def get_summary(db: Db, span: InPeriod) -> Any:
    return await dashboard.summary(db, *span)


@router.get("/traffic", response_model=TrafficTrend, summary="網路流量趨勢")
async def get_traffic(db: Db, span: InPeriod) -> Any:
    return await dashboard.traffic(db, *span)


@router.get("/logins", response_model=LoginTrend, summary="登入成功、失敗與異常趨勢")
async def get_logins(db: Db, span: InPeriod) -> Any:
    return await dashboard.logins(db, *span)


@router.get("/threat-types", response_model=list[ThreatType], summary="威脅類型分布")
async def get_threat_types(db: Db, span: InPeriod) -> Any:
    return await dashboard.threat_types(db, *span)


@router.get("/timeline", response_model=list[TimelineItem], summary="最近的安全事件")
async def get_timeline(db: Db, span: InPeriod, limit: Annotated[int, Query(ge=1, le=500)] = 50) -> Any:
    return await dashboard.timeline(db, *span, limit)
