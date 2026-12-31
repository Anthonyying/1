import uuid
from typing import Annotated, Any
from zoneinfo import ZoneInfo

from fastapi import APIRouter, File, Form, UploadFile

from app.api.deps import (
    Admin,
    AppSettings,
    DbSession,
    Info,
    IngestActor,
    LoggedIn,
    Paging,
    RedisClient,
)
from app.core.enums import SourceType
from app.schemas.common import ErrorResponse, Page
from app.schemas.ingest import BatchRead, BatchResult, LogBatchCreate
from app.services import ingest as service


def _response(result: service.IngestResult) -> dict[str, Any]:
    batch = BatchRead.model_validate(result.batch).model_dump()
    return batch | {"detection": result.detection}


router = APIRouter(prefix="/ingest", tags=["ingest"])
_TOO_LARGE: dict[int | str, dict[str, Any]] = {
    413: {"model": ErrorResponse, "description": "超過 10 MB 或 50,000 行"}
}


@router.post(
    "/files",
    status_code=201,
    response_model=BatchResult,
    responses=_TOO_LARGE | {409: {"model": ErrorResponse, "description": "檔案已匯入過"}},
    summary="匯入日誌檔並執行偵測",
)
async def import_file(
    user: Admin,
    db: DbSession,
    redis: RedisClient,
    settings: AppSettings,
    info: Info,
    file: Annotated[UploadFile, File()],
    source_type: Annotated[SourceType, Form()],
    timezone: Annotated[ZoneInfo, Form(description="日誌沒有時區時採用的 IANA 名稱")] = ZoneInfo(  # noqa: B008
        "UTC"
    ),
) -> Any:
    service.check_size(file.size or 0)
    result = await service.ingest(
        db,
        redis,
        settings,
        info,
        await file.read(),
        source_type,
        timezone,
        actor_id=user.id,
        filename=file.filename,
        is_file=True,
    )
    return _response(result)


@router.post(
    "/logs",
    status_code=201,
    response_model=BatchResult,
    responses=_TOO_LARGE,
    summary="送入日誌行並執行偵測（管理員或金鑰）",
)
async def import_lines(
    actor_id: IngestActor,
    db: DbSession,
    redis: RedisClient,
    settings: AppSettings,
    info: Info,
    body: LogBatchCreate,
) -> Any:
    content = "\n".join(body.lines).encode(errors="replace")
    result = await service.ingest(
        db, redis, settings, info, content, body.source_type, body.timezone, actor_id=actor_id
    )
    return _response(result)


@router.get("/batches", response_model=Page[BatchRead], summary="匯入紀錄")
async def list_batches(_: LoggedIn, db: DbSession, page: Paging) -> Any:
    return await service.list_batches(db, page)


@router.post("/batches/{batch_id}/detect", response_model=BatchResult, summary="重新執行偵測")
async def redetect(
    batch_id: uuid.UUID,
    user: Admin,
    db: DbSession,
    redis: RedisClient,
    settings: AppSettings,
    info: Info,
) -> Any:
    return _response(await service.redetect(db, redis, settings, info, user.id, batch_id))
