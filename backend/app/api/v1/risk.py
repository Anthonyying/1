from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter

from app.api.deps import DbSession, LoggedIn, Paging
from app.core.enums import EntityType
from app.schemas.common import Page
from app.schemas.ingest import EntityRiskRead
from app.services import risk as service

router = APIRouter(prefix="/risk", tags=["risk"])


@router.get("/entities", response_model=Page[EntityRiskRead], summary="IP 或帳號風險排名")
async def list_entities(
    _: LoggedIn, db: DbSession, page: Paging, entity_type: EntityType
) -> dict[str, Any]:
    return await service.list_entities(db, entity_type, page, datetime.now(UTC))
