"""統一的錯誤格式：{"error": {code, message, details, request_id}}。"""

from typing import Any

import structlog
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from redis.exceptions import RedisError
from sqlalchemy.exc import DBAPIError, IntegrityError
from starlette.exceptions import HTTPException

log = structlog.get_logger(__name__)


class AppError(Exception):
    def __init__(
        self,
        status_code: int,
        code: str,
        message: str,
        details: Any = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.details = details
        self.headers = headers


def not_found(resource: str) -> AppError:
    return AppError(404, "not_found", f"找不到指定的{resource}")


def forbidden(message: str = "你的角色沒有執行此操作的權限") -> AppError:
    return AppError(403, "forbidden", message)


def token_invalid(message: str = "請重新登入") -> AppError:
    return AppError(401, "token_invalid", message, headers={"WWW-Authenticate": "Bearer"})


def error_body(code: str, message: str, details: Any = None) -> dict[str, Any]:
    request_id = structlog.contextvars.get_contextvars().get("request_id")
    return {
        "error": {"code": code, "message": message, "details": details, "request_id": request_id}
    }


HTTP_ERRORS = {
    400: ("bad_request", "請求格式不正確"),
    404: ("not_found", "找不到此路徑"),
    405: ("method_not_allowed", "此路徑不支援這個 HTTP 方法"),
}


def register_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(AppError)
    async def handle_app_error(_: Request, exc: AppError) -> JSONResponse:
        return JSONResponse(
            error_body(exc.code, exc.message, exc.details), exc.status_code, headers=exc.headers
        )

    @app.exception_handler(HTTPException)
    async def handle_http_error(_: Request, exc: HTTPException) -> JSONResponse:
        code, message = HTTP_ERRORS.get(exc.status_code, ("http_error", str(exc.detail)))
        return JSONResponse(error_body(code, message), exc.status_code, headers=exc.headers)

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(_: Request, exc: RequestValidationError) -> JSONResponse:
        # 不回傳 input，以免把密碼寫進回應或日誌
        details = [
            {"field": ".".join(str(part) for part in err["loc"]), "message": err["msg"]}
            for err in exc.errors()
        ]
        return JSONResponse(error_body("validation_error", "請求內容不正確", details), 422)

    @app.exception_handler(IntegrityError)
    async def handle_integrity_error(_: Request, exc: IntegrityError) -> JSONResponse:
        # 只記錄 SQLSTATE；完整訊息會包含資料內容
        log.warning("database_conflict", sqlstate=getattr(exc.orig, "sqlstate", None))
        return JSONResponse(error_body("conflict", "資料與現有紀錄衝突"), 409)

    @app.exception_handler(DBAPIError)
    async def handle_database_error(_: Request, exc: DBAPIError) -> JSONResponse:
        sqlstate = getattr(exc.orig, "sqlstate", None) or ""
        if sqlstate.startswith("22"):  # data exception，例如文字中含有 NUL
            return JSONResponse(error_body("bad_request", "資料包含無法處理的內容"), 400)
        if exc.connection_invalidated or sqlstate.startswith(("08", "53", "57")):
            return _unavailable(exc)
        log.error("database_error", exc_info=exc)
        return JSONResponse(error_body("internal_error", "系統發生未預期的錯誤"), 500)

    @app.exception_handler(RedisError)
    @app.exception_handler(OSError)  # asyncpg 無法連線時直接拋出 OSError
    async def handle_dependency_error(_: Request, exc: Exception) -> JSONResponse:
        return _unavailable(exc)


def _unavailable(exc: Exception) -> JSONResponse:
    log.error("dependency_unavailable", exc_info=exc)
    return JSONResponse(error_body("service_unavailable", "服務暫時無法使用，請稍後再試"), 503)
