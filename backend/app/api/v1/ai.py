"""AI security analyst."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.ai import service
from app.ai.base import LLMError, LLMProvider
from app.ai.factory import get_provider
from app.ai.schemas import AiAnswer, AiStatus, AnalysisRequest, ChatRequest
from app.api.deps import require_permission
from app.db.session import get_db
from app.models import Alert, AlertNote, SecurityEvent

router = APIRouter(prefix="/ai", tags=["ai"], dependencies=[Depends(require_permission("alerts:read"))])
Db = Annotated[Session, Depends(get_db)]
Provider = Annotated[LLMProvider, Depends(get_provider)]
NOTE_LIMIT = 20


@router.get("/status", summary="目前使用的模型")
def get_status(provider: Provider) -> AiStatus:
    return AiStatus(provider=provider.name, model=provider.model, is_mock=provider.is_mock)


@router.post("/chat", summary="用自然語言詢問安全事件")
def post_chat(request: ChatRequest, db: Db, provider: Provider) -> AiAnswer:
    try:
        return service.chat(db, provider, request)
    except LLMError as error:
        raise HTTPException(503, error.message) from error


@router.post("/alerts/{alert_id}/analysis", summary="分析單一警報")
def post_analysis(alert_id: UUID, request: AnalysisRequest, db: Db, provider: Provider) -> AiAnswer:
    row = db.execute(
        select(Alert, SecurityEvent).join(SecurityEvent, Alert.event_id == SecurityEvent.id).where(Alert.id == alert_id)
    ).one_or_none()
    if row is None:
        raise HTTPException(404, "找不到這個警報。")
    facts = service.to_facts(*row)
    notes = db.scalars(
        select(AlertNote.content)
        .where(AlertNote.alert_id == alert_id, AlertNote.kind == "note")
        .order_by(AlertNote.created_at.desc())
        .limit(NOTE_LIMIT)
    ).all()
    db.rollback()  # Release the connection while the model answers.
    try:
        return service.analyze(provider, request.task, facts, list(notes))
    except LLMError as error:
        raise HTTPException(503, error.message) from error
