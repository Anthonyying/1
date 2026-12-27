"""AI security analyst."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession

from app.ai.base import LLMProvider
from app.ai.factory import get_provider
from app.ai.schemas import AiStatus, AnalysisResponse, QueryRequest, QueryResponse
from app.api.deps import get_current_user
from app.db.session import get_db
from app.services import ai

router = APIRouter(prefix="/ai", tags=["ai"], dependencies=[Depends(get_current_user)])
Db = Annotated[AsyncSession, Depends(get_db)]
Provider = Annotated[LLMProvider, Depends(get_provider)]


@router.get("/status", summary="目前使用的模型")
async def get_status(provider: Provider) -> AiStatus:
    return AiStatus(provider=provider.name, model=provider.model, is_mock=provider.is_mock)
