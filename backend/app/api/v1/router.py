from fastapi import APIRouter

from app.api.v1 import alerts, auth, health, ingest, records, risk, users
from app.schemas.common import ErrorResponse

_DESCRIPTIONS = {401: "未登入或 token 失效", 403: "權限不足", 422: "請求內容不正確"}

api_router = APIRouter(
    responses={
        status: {"model": ErrorResponse, "description": description}
        for status, description in _DESCRIPTIONS.items()
    }
)
api_router.include_router(health.router)
api_router.include_router(auth.router)
api_router.include_router(users.router)
api_router.include_router(ingest.router)
api_router.include_router(records.router)
api_router.include_router(risk.router)
api_router.include_router(alerts.router)
