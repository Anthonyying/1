"""Synthetic events, alerts and logs for tests. Never used by the application.

For browser tests: DATABASE_URL=... python -m tests.insights.seed
"""

import asyncio
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.db.session import create_engine, create_session_factory
from app.models import Alert, IngestBatch, LogEntry, SecurityEvent


def event(title: str, score: int, at: datetime, **changes) -> SecurityEvent:
    values = {
        "id": uuid.uuid4(),
        "dedup_key": uuid.uuid4().hex,
        "event_type": "brute_force",
        "detector": "rule",
        "rule_id": "AUTH-001",
        "title": title,
        "risk_score": score,
        "confidence": 0.9,
        "source_ip": "203.0.113.24",
        "username": "root",
        "first_seen": at - timedelta(minutes=5),
        "last_seen": at,
        "event_count": 42,
        "reasons": [
            {
                "code": "failed_logins",
                "description": "5 分鐘內登入失敗 42 次",
                "observed": 42,
                "threshold": 5,
            }
        ],
    }
    return SecurityEvent(**(values | changes))


def log(at: datetime, **changes) -> LogEntry:
    values = {
        "occurred_at": at,
        "source_type": "web",
        "category": "web",
        "action": "http_request",
        "outcome": "success",
        "message": "GET / 200",
        "raw": "GET / 200",
    }
    return LogEntry(**(values | changes))


async def seed(db: AsyncSession, now: datetime) -> None:
    """Inside 24 hours: 5 genuine events (one without an alert) and 1 false positive."""

    def ago(hours: float) -> datetime:
        return now - timedelta(hours=hours)

    login = {"source_type": "ssh", "category": "auth", "action": "login"}
    events = [
        event("SSH 暴力破解後登入成功", 95, ago(1)),
        event("同一來源嘗試多個帳號", 75, ago(2), rule_id="AUTH-002"),
        event(
            "帳號 alice 從新網段登入",
            65,
            ago(3),
            event_type="anomalous_login",
            source_ip="198.51.100.77",
            username="alice",
        ),
        event(
            "短時間大量請求",
            85,
            ago(4),
            event_type="request_flood",
            source_ip="198.51.100.77",
            username=None,
        ),
        event("誤報：弱點掃描", 80, ago(5), event_type="suspicious_ip", source_ip="10.0.0.5"),
        event("昨天的暴力破解", 72, ago(30)),
    ]
    quiet = event("輕微異常", 20, ago(6), event_type="behavior_anomaly", source_ip=None)
    db.add_all([*events, quiet])
    await db.flush()
    states = ["open", "investigating", "resolved", "open", "closed", "open"]
    db.add_all(
        Alert(
            event_id=item.id,
            status=status,
            is_false_positive=item.title.startswith("誤報"),
            created_at=item.last_seen,
        )
        for item, status in zip(events, states, strict=True)
    )
    batch = IngestBatch(source_type="generic", filename="test")
    db.add(batch)
    await db.flush()
    logs = [
        *(log(ago(1.5), bytes_in=100, bytes_out=1000) for _ in range(3)),
        *(log(ago(2.5), outcome="failure", **login) for _ in range(4)),
        log(ago(2.5), **login),
        log(ago(48), bytes_out=999),
    ]
    for entry in logs:
        entry.batch_id = batch.id
    db.add_all(logs)
    await db.commit()


async def main() -> None:
    engine = create_engine(get_settings())
    async with create_session_factory(engine)() as db:
        await seed(db, datetime.now(UTC))
    await engine.dispose()


if __name__ == "__main__":
    asyncio.run(main())
