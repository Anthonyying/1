"""合成示範日誌。

只寫入日誌，不直接寫入事件或警報（見 docs/database.md）。批次狀態為 pending，
代表尚未執行偵測。IP 只使用 RFC 5737 文件用網段與私有網段。
"""

import random
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.enums import LogCategory, LogOutcome, SourceType
from app.models import IngestBatch, LogEntry
from app.services.audit import RequestInfo, record_audit

BATCH_NAME = "demo-synthetic"
ATTACKER_IPS = ("203.0.113.24", "198.51.100.77")
OFFICE_IPS = tuple(f"10.20.0.{n}" for n in range(10, 30))
USERNAMES = ("alice", "bob", "carol", "deploy")
WEB_PATHS = ("/", "/login", "/products", "/api/items", "/static/app.js")


def _ssh_log(at: datetime, ip: str, username: str, success: bool) -> LogEntry:
    message = f"{'Accepted' if success else 'Failed'} password for {username} from {ip} port 52022"
    return LogEntry(
        occurred_at=at,
        source_type=SourceType.SSH,
        category=LogCategory.AUTH,
        action="login",
        outcome=LogOutcome.SUCCESS if success else LogOutcome.FAILURE,
        hostname="bastion-01",
        source_ip=ip,
        username=username,
        process="sshd",
        message=message,
        raw=f"{at:%b %d %H:%M:%S} bastion-01 sshd[1022]: {message} ssh2",
        attributes={"synthetic": True},
    )


def _web_log(rng: random.Random, at: datetime) -> LogEntry:
    ip, path = rng.choice(OFFICE_IPS), rng.choice(WEB_PATHS)
    status = rng.choices((200, 304, 404, 500), (90, 5, 4, 1))[0]
    size = rng.randint(200, 40_000)
    return LogEntry(
        occurred_at=at,
        source_type=SourceType.WEB,
        category=LogCategory.WEB,
        action="http_request",
        outcome=LogOutcome.SUCCESS if status < 400 else LogOutcome.FAILURE,
        hostname="web-01",
        source_ip=ip,
        http_method="GET",
        http_path=path,
        http_status=status,
        bytes_out=size,
        message=f"GET {path} {status}",
        raw=f'{ip} - - [{at:%d/%b/%Y:%H:%M:%S +0000}] "GET {path} HTTP/1.1" {status} {size}',
        attributes={"synthetic": True},
    )


def generate_logs(now: datetime, seed: int = 42) -> dict[SourceType, list[LogEntry]]:
    """最近 24 小時的正常流量，加上兩個來源的密集登入失敗。"""
    rng = random.Random(seed)  # noqa: S311 - 只用於測試資料

    def recent() -> datetime:
        return now - timedelta(minutes=rng.uniform(1, 24 * 60))

    web = [_web_log(rng, recent()) for _ in range(600)]
    ssh = [
        _ssh_log(recent(), rng.choice(OFFICE_IPS), rng.choice(USERNAMES), rng.random() > 0.08)
        for _ in range(150)
    ]
    for ip in ATTACKER_IPS:
        start = now - timedelta(hours=rng.uniform(2, 20))
        ssh += [
            _ssh_log(start + timedelta(seconds=4 * n), ip, rng.choice(("root", "admin")), False)
            for n in range(rng.randint(30, 90))
        ]
    return {SourceType.WEB: web, SourceType.SSH: ssh}


async def seed_demo(db: AsyncSession, now: datetime | None = None) -> int:
    """回傳寫入的日誌筆數；已有示範資料時不做任何事並回傳 0。"""
    if await db.scalar(select(IngestBatch.id).where(IngestBatch.filename == BATCH_NAME).limit(1)):
        return 0
    total = 0
    for source_type, logs in generate_logs(now or datetime.now(UTC)).items():
        batch = IngestBatch(source_type=source_type, filename=BATCH_NAME, accepted_count=len(logs))
        db.add(batch)
        await db.flush()
        for entry in logs:
            entry.batch_id = batch.id
        db.add_all(logs)
        total += len(logs)
    record_audit(db, RequestInfo(), "demo.seed", details={"logs": total})
    await db.commit()
    return total
