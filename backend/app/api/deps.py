import hmac
import uuid
from contextlib import suppress
from ipaddress import ip_address
from typing import Annotated

import structlog
from fastapi import Depends, Query, Request
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer
from pydantic import AwareDatetime
from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.requests import HTTPConnection

from app.core.config import Settings
from app.core.enums import AlertStatus, EventType, RoleName, Severity
from app.core.errors import forbidden, token_invalid
from app.core.redis import get_redis
from app.core.security import TokenClaims
from app.db.session import get_db
from app.schemas.common import IpString, PageParams, TimeRange
from app.schemas.security import AlertFilter, EventFilter
from app.schemas.user import CurrentUser
from app.services.audit import RequestInfo
from app.services.auth import authenticate


def get_app_settings(connection: HTTPConnection) -> Settings:
    return connection.app.state.settings


DbSession = Annotated[AsyncSession, Depends(get_db)]
RedisClient = Annotated[Redis, Depends(get_redis)]
AppSettings = Annotated[Settings, Depends(get_app_settings)]

_bearer = HTTPBearer(auto_error=False, description="POST /api/v1/auth/login 取得的 access_token")


async def get_auth(
    db: DbSession,
    redis: RedisClient,
    settings: AppSettings,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
) -> tuple[CurrentUser, TokenClaims]:
    if credentials is None:
        raise token_invalid("請先登入")
    return await authenticate(db, redis, settings, credentials.credentials)


Auth = Annotated[tuple[CurrentUser, TokenClaims], Depends(get_auth)]


async def get_current_user(auth: Auth) -> CurrentUser:
    return auth[0]


LoggedIn = Annotated[CurrentUser, Depends(get_current_user)]


async def require_admin(user: LoggedIn) -> CurrentUser:
    if user.role != RoleName.ADMIN:
        raise forbidden()
    return user


Admin = Annotated[CurrentUser, Depends(require_admin)]


_ingest_key = APIKeyHeader(
    name="X-Ingest-Key", auto_error=False, description="機器送入日誌用的金鑰（INGEST_API_KEY）"
)


async def get_ingest_actor(
    db: DbSession,
    redis: RedisClient,
    settings: AppSettings,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
    key: Annotated[str | None, Depends(_ingest_key)],
) -> uuid.UUID | None:
    """接受金鑰或管理員 token。以金鑰送入時沒有對應的使用者，回傳 None。"""
    if key is None:
        user, _ = await get_auth(db, redis, settings, credentials)
        return (await require_admin(user)).id
    expected = settings.ingest_api_key
    if expected is None or not hmac.compare_digest(
        key.encode(), expected.get_secret_value().encode()
    ):
        raise token_invalid("匯入金鑰無效")
    return None


IngestActor = Annotated[uuid.UUID | None, Depends(get_ingest_actor)]


async def get_request_info(request: Request) -> RequestInfo:
    ip = None
    if request.client:
        # 經由 Unix socket 等方式連入時，host 可能不是 IP
        with suppress(ValueError):
            ip = str(ip_address(request.client.host))
    return RequestInfo(
        ip=ip,
        request_id=structlog.contextvars.get_contextvars().get("request_id"),
    )


Info = Annotated[RequestInfo, Depends(get_request_info)]


async def get_page(
    page: Annotated[int, Query(ge=1, le=1_000_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=100)] = 20,
) -> PageParams:
    return PageParams(page=page, page_size=page_size)


Paging = Annotated[PageParams, Depends(get_page)]


async def get_period(
    start: Annotated[AwareDatetime | None, Query(alias="from", description="包含")] = None,
    end: Annotated[AwareDatetime | None, Query(alias="to", description="不包含")] = None,
) -> TimeRange:
    return TimeRange(start=start, end=end)


Period = Annotated[TimeRange, Depends(get_period)]
SearchText = Annotated[str | None, Query(max_length=200)]
ShortText = Annotated[str | None, Query(max_length=255)]


async def get_event_filter(
    period: Period,
    event_type: EventType | None = None,
    severity: Annotated[list[Severity] | None, Query()] = None,
    source_ip: IpString | None = None,
    username: ShortText = None,
    q: SearchText = None,
) -> EventFilter:
    return EventFilter(
        start=period.start,
        end=period.end,
        event_type=event_type,
        severity=severity or [],
        source_ip=source_ip,
        username=username,
        q=q,
    )


EventFilters = Annotated[EventFilter, Depends(get_event_filter)]


async def get_alert_filter(
    event: EventFilters,
    status: Annotated[list[AlertStatus] | None, Query()] = None,
    assignee_id: uuid.UUID | None = None,
    is_false_positive: bool | None = None,
) -> AlertFilter:
    return AlertFilter(
        **dict(event),
        status=status or [],
        assignee_id=assignee_id,
        is_false_positive=is_false_positive,
    )


AlertFilters = Annotated[AlertFilter, Depends(get_alert_filter)]
