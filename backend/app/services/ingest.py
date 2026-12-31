"""日誌匯入：解析、交易一（寫入日誌），接著執行偵測。"""

import asyncio
import hashlib
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, tzinfo
from typing import Any

import structlog
from redis.asyncio import Redis
from sqlalchemy import insert, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import joinedload

from app.core.config import Settings
from app.core.enums import BatchStatus, SourceType
from app.core.errors import AppError, not_found
from app.models import IngestBatch, LogEntry
from app.parsers import parse
from app.schemas.common import PageParams
from app.services.audit import RequestInfo, record_audit
from app.services.detection import Outcome, run_detection
from app.services.log_loader import FIELDS
from app.services.query import paginate

MAX_BYTES = 10 * 1024 * 1024
MAX_LINES = 50_000
_ERROR_SAMPLES = 20
_INSERT_CHUNK = 5_000
log = structlog.get_logger(__name__)


@dataclass(frozen=True)
class IngestResult:
    batch: IngestBatch
    detection: Outcome | None
    """None 代表偵測失敗。"""


def check_size(size: int) -> None:
    if size > MAX_BYTES:
        raise AppError(413, "payload_too_large", "單次匯入上限為 10 MB")


def _duplicate() -> AppError:
    return AppError(409, "duplicate_import", "這個檔案已經匯入過")


def _is_duplicate(error: IntegrityError) -> bool:
    return "content_sha256" in str(error.orig)


async def _get_batch(db: AsyncSession, batch_id: uuid.UUID) -> IngestBatch:
    batch = await db.scalar(
        select(IngestBatch)
        .options(joinedload(IngestBatch.creator))
        .where(IngestBatch.id == batch_id)
        .execution_options(populate_existing=True)
    )
    if batch is None:
        raise not_found("匯入紀錄")
    return batch


async def list_batches(db: AsyncSession, page: PageParams) -> dict[str, Any]:
    query = select(IngestBatch).options(joinedload(IngestBatch.creator))
    return await paginate(db, query, page, IngestBatch.created_at.desc(), IngestBatch.id)


async def ingest(
    db: AsyncSession,
    redis: Redis,
    settings: Settings,
    info: RequestInfo,
    content: bytes,
    source_type: SourceType,
    tz: tzinfo,
    *,
    actor_id: uuid.UUID | None = None,
    filename: str | None = None,
    is_file: bool = False,
    now: datetime | None = None,
) -> IngestResult:
    """匯入並偵測。偵測失敗時日誌仍會保留，批次狀態為 failed。"""
    check_size(len(content))
    # 換行數略多於紀錄數（例如 CSV 欄位內的換行），足以作為解析前的上限
    if content.count(b"\n") > MAX_LINES:
        raise AppError(413, "payload_too_large", "單次匯入上限為 50,000 行")
    digest = hashlib.sha256(content).hexdigest() if is_file else None
    if digest and await db.scalar(
        select(IngestBatch.id).where(IngestBatch.content_sha256 == digest)
    ):
        raise _duplicate()

    result = await asyncio.to_thread(
        parse, content, source_type.value, tz=tz, now=now or datetime.now(UTC)
    )
    if len(result.logs) > MAX_LINES:
        raise AppError(413, "payload_too_large", "單次匯入上限為 50,000 筆")
    if not result.logs:
        # 不留下紀錄，讓使用者改選正確的來源類型後能重新匯入同一個檔案
        details = [
            {"field": f"line {error.line_number}", "message": error.reason}
            for error in result.errors[:_ERROR_SAMPLES]
        ]
        raise AppError(422, "validation_error", "沒有任何一行可以解析，請確認日誌來源類型", details)

    batch_id = uuid.uuid4()
    db.add(
        IngestBatch(
            id=batch_id,
            created_by=actor_id,
            source_type=source_type.value,
            filename=filename,
            content_sha256=digest,
            accepted_count=len(result.logs),
            rejected_count=len(result.errors),
            error_samples=[
                {"line": error.line_number, "message": error.reason}
                for error in result.errors[:_ERROR_SAMPLES]
            ],
        )
    )
    try:
        await db.flush()
    except IntegrityError as error:
        # 兩個請求同時匯入同一個檔案
        if _is_duplicate(error):
            raise _duplicate() from error
        raise
    for start in range(0, len(result.logs), _INSERT_CHUNK):
        rows = [
            {name: getattr(entry, name) for name in FIELDS} | {"batch_id": batch_id}
            for entry in result.logs[start : start + _INSERT_CHUNK]
        ]
        await db.execute(insert(LogEntry), rows)
    record_audit(
        db,
        info,
        "log.import",
        actor_id=actor_id,
        target_type="ingest_batch",
        target_id=batch_id,
        details={
            "source_type": source_type.value,
            "filename": filename,
            "accepted": len(result.logs),
            "rejected": len(result.errors),
        },
    )
    await db.commit()
    return await _detect(db, redis, settings, batch_id)


async def redetect(
    db: AsyncSession,
    redis: Redis,
    settings: Settings,
    info: RequestInfo,
    actor_id: uuid.UUID,
    batch_id: uuid.UUID,
) -> IngestResult:
    """重新執行偵測。結果以 dedup_key 合併，因此對已完成的批次重跑也不會產生重複事件。"""
    await _get_batch(db, batch_id)
    record_audit(
        db,
        info,
        "log.detect",
        actor_id=actor_id,
        target_type="ingest_batch",
        target_id=batch_id,
    )
    await db.commit()
    return await _detect(db, redis, settings, batch_id)


async def _detect(
    db: AsyncSession, redis: Redis, settings: Settings, batch_id: uuid.UUID
) -> IngestResult:
    outcome: Outcome | None = None
    try:
        outcome = await run_detection(db, redis, settings, batch_id)
    except Exception:
        # 日誌已經存好，因此回報批次失敗而不是讓整個請求失敗
        log.exception("detection_failed", batch_id=str(batch_id))
        await db.rollback()
        await db.execute(
            update(IngestBatch)
            .where(IngestBatch.id == batch_id)
            .values(status=BatchStatus.FAILED, completed_at=None)
        )
        await db.commit()
    return IngestResult(await _get_batch(db, batch_id), outcome)
