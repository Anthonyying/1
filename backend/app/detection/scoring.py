"""IP 與帳號的實體風險。"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime, timedelta

_LOOKBACK = timedelta(days=7)
_HALF_LIFE = timedelta(hours=24)


def entity_risk(events: Iterable[tuple[int, datetime]], now: datetime) -> int:
    """由 (風險分數, 最後發生時間) 計算 0–100 的實體風險，每 24 小時減半。

    呼叫端須先排除誤報事件。超過 7 天的事件不計。
    """
    remaining = 1.0
    for score, last_seen in events:
        age = max(timedelta(0), now - last_seen)
        if age <= _LOOKBACK:
            remaining *= 1 - score / 100 * 0.5 ** (age / _HALF_LIFE)
    return round(100 * (1 - remaining))
