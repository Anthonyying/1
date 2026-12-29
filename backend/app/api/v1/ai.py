"""AI 資安分析助手。"""

import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends

from app.ai.base import LLMProvider
from app.ai.factory import get_provider
from app.ai.schemas import (
    AiStatus,
    AnalysisResponse,
    LogAnalysisRequest,
    QueryRequest,
    QueryResponse,
)
from app.api.deps import DbSession, LoggedIn, RedisClient
from app.schemas.common import ErrorResponse
from app.services import ai as service

router = APIRouter(
    prefix="/ai",
    tags=["ai"],
    responses={
        429: {"model": ErrorResponse, "description": "超過每分鐘次數上限"},
        502: {"model": ErrorResponse, "description": "AI 服務無法回答"},
    },
)
Provider = Annotated[LLMProvider, Depends(get_provider)]


@router.get("/status", response_model=AiStatus, summary="目前使用的 AI 供應商")
async def get_status(_: LoggedIn, provider: Provider) -> Any:
    return service.describe(provider)


@router.post("/query", response_model=QueryResponse, summary="用自然語言查詢安全事件")
async def query(
    body: QueryRequest, user: LoggedIn, db: DbSession, redis: RedisClient, provider: Provider
) -> Any:
    return await service.answer_question(db, redis, provider, user.id, body)


@router.post(
    "/events/{event_id}/analysis", response_model=AnalysisResponse, summary="分析單一安全事件"
)
async def analyze_event(
    event_id: uuid.UUID, user: LoggedIn, db: DbSession, redis: RedisClient, provider: Provider
) -> Any:
    return await service.analyze_event(db, redis, provider, user.id, event_id)


@router.post("/logs/analysis", response_model=AnalysisResponse, summary="分析選取的日誌")
async def analyze_logs(
    body: LogAnalysisRequest,
    user: LoggedIn,
    db: DbSession,
    redis: RedisClient,
    provider: Provider,
) -> Any:
    return await service.analyze_logs(db, redis, provider, user.id, body.log_ids)
