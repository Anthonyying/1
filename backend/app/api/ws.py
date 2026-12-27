"""即時通知的 WebSocket，協定見 docs/api.md。

瀏覽器無法在 WebSocket 加上 Authorization 標頭，而 URL 會留在存取紀錄中，
所以 token 由連線後的第一則訊息傳送。
"""

import asyncio
import json
import time

import structlog
from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from redis.exceptions import RedisError
from sqlalchemy.exc import SQLAlchemyError

from app.core.errors import AppError
from app.services.auth import authenticate

router = APIRouter()
log = structlog.get_logger(__name__)

AUTH_TIMEOUT_SECONDS = 5
PING_SECONDS = 25  # 契約上限為 30 秒，預留檢查 token 的時間
CLOSE_UNAUTHORIZED = 4401
CLOSE_TRY_AGAIN = 1013


async def _receive_token(websocket: WebSocket) -> str | None:
    try:
        text = await asyncio.wait_for(websocket.receive_text(), AUTH_TIMEOUT_SECONDS)
        message = json.loads(text)
    except (TimeoutError, ValueError, KeyError):
        return None
    if not isinstance(message, dict) or message.get("type") != "auth":
        return None
    token = message.get("token")
    return token if isinstance(token, str) else None


async def _is_valid(websocket: WebSocket, token: str) -> bool:
    state = websocket.app.state
    async with state.session_factory() as db:
        try:
            await authenticate(db, state.redis, state.settings, token)
        except AppError:
            return False
    return True


async def _forward(websocket: WebSocket, queue: asyncio.Queue[str], token: str) -> None:
    """轉送通知並定期重新驗證，token 失效時返回。"""
    next_ping = time.monotonic() + PING_SECONDS
    while True:
        try:
            message = await asyncio.wait_for(queue.get(), max(next_ping - time.monotonic(), 0))
        except TimeoutError:
            if not await _is_valid(websocket, token):
                return
            await websocket.send_json({"type": "ping"})
            next_ping = time.monotonic() + PING_SECONDS
        else:
            await websocket.send_text(message)


async def _wait_for_disconnect(websocket: WebSocket) -> None:
    """持續讀取才能得知用戶端已離線；驗證後收到的內容不處理。"""
    while (await websocket.receive())["type"] != "websocket.disconnect":
        pass


@router.websocket("/ws")
async def realtime(websocket: WebSocket) -> None:
    await websocket.accept()
    hub = websocket.app.state.realtime
    try:
        token = await _receive_token(websocket)
        if token is None or not await _is_valid(websocket, token):
            await websocket.close(CLOSE_UNAUTHORIZED)
            return
        # 先加入 hub 再回覆，用戶端收到 auth.ok 之後的通知就不會遺漏
        queue = hub.connect()
        try:
            await websocket.send_json({"type": "auth.ok"})
            async with asyncio.TaskGroup() as group:
                forward = group.create_task(_forward(websocket, queue, token))
                disconnected = group.create_task(_wait_for_disconnect(websocket))
                await asyncio.wait({forward, disconnected}, return_when=asyncio.FIRST_COMPLETED)
                expired = not disconnected.done()
                forward.cancel()
                disconnected.cancel()
            if expired:
                await websocket.close(CLOSE_UNAUTHORIZED)
        finally:
            hub.disconnect(queue)
    except* WebSocketDisconnect:
        pass
    except* (RedisError, SQLAlchemyError, OSError):
        log.exception("websocket_dependency_failed")
        await websocket.close(CLOSE_TRY_AGAIN)
