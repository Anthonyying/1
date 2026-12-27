from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from app.services.health import check_health

router = APIRouter(tags=["health"])


@router.get("/health", summary="檢查資料庫與 Redis")
async def health(request: Request) -> JSONResponse:
    checks = await check_health(request.app.state.engine, request.app.state.redis)
    healthy = all(value == "ok" for value in checks.values())
    return JSONResponse(
        {"status": "ok" if healthy else "unavailable", **checks}, 200 if healthy else 503
    )
