import asyncio

import structlog
from redis.asyncio import Redis
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

log = structlog.get_logger(__name__)
TIMEOUT_SECONDS = 2


async def check_health(engine: AsyncEngine, redis: Redis) -> dict[str, str]:
    async def database() -> None:
        async with engine.connect() as connection:
            await connection.execute(text("SELECT 1"))

    async def probe(name: str, check: object) -> str:
        try:
            await asyncio.wait_for(check, TIMEOUT_SECONDS)
        except Exception:  # 任何失敗都代表相依服務不可用
            log.warning("health_check_failed", dependency=name, exc_info=True)
            return "unavailable"
        return "ok"

    database_status, redis_status = await asyncio.gather(
        probe("database", database()), probe("redis", redis.ping())
    )
    return {"database": database_status, "redis": redis_status}
