import uuid
from typing import Any
from urllib.parse import quote

from fastapi import APIRouter, Response

from app.api.deps import AppSettings, DbSession, Info, LoggedIn, Paging
from app.core.enums import ReportType
from app.schemas.common import Page
from app.schemas.report import ReportCreate, ReportDetail, ReportRead
from app.services import reports as service

router = APIRouter(prefix="/reports", tags=["reports"])


@router.get("", response_model=Page[ReportRead], summary="報告列表")
async def list_reports(
    _: LoggedIn, db: DbSession, page: Paging, type: ReportType | None = None
) -> dict[str, Any]:
    return await service.list_reports(db, page, type)


@router.post("", response_model=ReportDetail, status_code=201, summary="產生報告")
async def create_report(
    body: ReportCreate, actor: LoggedIn, db: DbSession, settings: AppSettings, info: Info
) -> Any:
    return await service.create_report(db, settings, info, actor, body)


@router.get("/{report_id}", response_model=ReportDetail, summary="報告內容")
async def get_report(report_id: uuid.UUID, _: LoggedIn, db: DbSession) -> Any:
    return await service.get_report(db, report_id)


@router.get(
    "/{report_id}/download",
    summary="下載 PDF 或 CSV",
    response_class=Response,
    responses={200: {"content": {"application/pdf": {}, "text/csv": {}}}},
)
async def download_report(
    report_id: uuid.UUID, actor: LoggedIn, db: DbSession, info: Info, format: service.Format = "pdf"
) -> Response:
    file, media_type, filename = await service.download_report(db, info, actor, report_id, format)
    return Response(
        file,
        media_type=media_type,
        headers={
            "Content-Disposition": (
                f"attachment; filename=\"report.{format}\"; filename*=UTF-8''{quote(filename)}"
            ),
            "Cache-Control": "no-store",
        },
    )
