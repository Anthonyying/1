from redis.asyncio import Redis
from starlette.requests import HTTPConnection

from app.core.config import Settings


def create_redis(settings: Settings) -> Redis:
    return Redis.from_url(
        settings.redis_url, decode_responses=True, socket_connect_timeout=3, socket_timeout=5
    )


def get_redis(connection: HTTPConnection) -> Redis:
    return connection.app.state.redis
