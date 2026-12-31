"""即時通知：commit 後發布到 Redis，每個後端程序再轉送給自己的 WebSocket 連線。"""

import asyncio
import json
from datetime import UTC, datetime
from typing import Any, Literal

import structlog
from redis.asyncio import Redis
from redis.exceptions import RedisError

CHANNEL = "sentinel:realtime"
QUEUE_SIZE = 100
log = structlog.get_logger(__name__)

MessageType = Literal["event.created", "alert.created", "alert.updated"]


async def publish(redis: Redis, message_type: MessageType, data: dict[str, Any]) -> None:
    """只能在 commit 之後呼叫。資料已經存好，所以發布失敗只記錄，不影響請求。"""
    message = {"type": message_type, "ts": datetime.now(UTC).isoformat(), "data": data}
    try:
        await redis.publish(CHANNEL, json.dumps(message, ensure_ascii=False))
    except RedisError:
        log.warning("realtime_publish_failed", message_type=message_type, exc_info=True)


class RealtimeHub:
    """整個程序共用一個 Redis 訂閱，再分送到各連線的佇列。"""

    def __init__(self, redis: Redis) -> None:
        self._redis = redis
        self._queues: set[asyncio.Queue[str]] = set()
        self.subscribed = asyncio.Event()

    def connect(self) -> asyncio.Queue[str]:
        queue: asyncio.Queue[str] = asyncio.Queue(QUEUE_SIZE)
        self._queues.add(queue)
        return queue

    def disconnect(self, queue: asyncio.Queue[str]) -> None:
        self._queues.discard(queue)

    async def run(self) -> None:
        delay = 1
        while True:
            try:
                async with self._redis.pubsub(ignore_subscribe_messages=True) as pubsub:
                    await pubsub.subscribe(CHANNEL)
                    self.subscribed.set()
                    delay = 1
                    while True:
                        message = await pubsub.get_message(timeout=1)
                        if message:
                            self._broadcast(message["data"])
            except (RedisError, OSError) as exc:
                self.subscribed.clear()
                log.warning("realtime_subscription_lost", retry_seconds=delay, error=str(exc))
                await asyncio.sleep(delay)
                delay = min(delay * 2, 30)

    def _broadcast(self, message: str) -> None:
        for queue in self._queues:
            try:
                queue.put_nowait(message)
            except asyncio.QueueFull:
                # 用戶端太慢；訊息只是通知，丟棄不會遺失資料
                log.warning("realtime_message_dropped")
