"""合成示範資料：產生原始日誌文字，經由正式的匯入與偵測流程寫入。

IP 只使用 RFC 5737 文件用網段與私有網段，內容可由相同的 now 重現。
"""

from datetime import UTC, datetime, timedelta

from redis.asyncio import Redis
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.enums import SourceType
from app.detection.synthetic import SyntheticLogs
from app.models import IngestBatch
from app.services.audit import RequestInfo
from app.services.baseline import load_model, train_model
from app.services.ingest import ingest

BATCH_NAME = "demo-synthetic"
_SSH_DAYS = 14


def normal_logs(now: datetime) -> list[tuple[SourceType, list[str]]]:
    """14 天的 SSH 登入與最近 24 小時的網站流量。"""
    # 登入集中在 UTC 01:00 至 04:00，即台北時間上午；最後一天必須已經結束
    last_day = (now - timedelta(hours=4, minutes=5)).replace(
        hour=1, minute=0, second=0, microsecond=0
    )
    if last_day > now - timedelta(hours=3, minutes=5):
        last_day -= timedelta(days=1)
    ssh = SyntheticLogs(seed=1, start=last_day - timedelta(days=_SSH_DAYS - 1))
    web = SyntheticLogs(seed=2, start=(now - timedelta(hours=24)).replace(second=0, microsecond=0))
    return [
        (SourceType.SSH, ssh.normal_ssh(days=_SSH_DAYS)),
        (SourceType.WEB, web.normal_web(minutes=24 * 60 - 1, activity=0.12)),
    ]


def attack_logs(now: datetime) -> list[tuple[SourceType, list[str]]]:
    """最近 24 小時內的攻擊情境，每種使用不同來源。"""
    logs = SyntheticLogs(seed=3)

    def ago(hours: float) -> datetime:
        return now - timedelta(hours=hours)

    ssh = [
        logs.brute_force(ago(20), ip="203.0.113.24", count=40),
        logs.password_spraying(ago(16), ip="203.0.113.31"),
        logs.distributed_brute_force(ago(11)),
        logs.brute_force(ago(6), ip="203.0.113.77", user="alice", succeeds=True),
    ]
    web = [
        logs.request_flood(ago(18), ip="203.0.113.90", count=900),
        logs.web_scan(ago(13), ip="203.0.113.101"),
        logs.web_attacks(ago(8), ip="203.0.113.113"),
        logs.bulk_download(ago(4), ip="203.0.113.140"),
        logs.object_enumeration(ago(2), ip="203.0.113.150"),
    ]
    return [
        (SourceType.SSH, [line for lines in ssh for line in lines]),
        (SourceType.WEB, [line for lines in web for line in lines]),
    ]


async def seed_demo(
    db: AsyncSession, redis: Redis, settings: Settings, now: datetime | None = None
) -> int:
    """回傳寫入的日誌筆數；已有示範資料時不做任何事並回傳 0。"""
    if await db.scalar(select(IngestBatch.id).where(IngestBatch.filename == BATCH_NAME).limit(1)):
        return 0
    now = now or datetime.now(UTC)

    async def add(batches: list[tuple[SourceType, list[str]]]) -> int:
        total = 0
        for source_type, lines in batches:
            result = await ingest(
                db,
                redis,
                settings,
                RequestInfo(),
                "\n".join(lines).encode(),
                source_type,
                UTC,
                filename=BATCH_NAME,
                now=now,
            )
            if result.detection is None:
                raise RuntimeError("示範資料的偵測失敗，詳見日誌")
            total += result.batch.accepted_count
        return total

    total = await add(normal_logs(now))
    # 先以正常流量建立基準模型，攻擊情境才能示範 ML-001；不覆寫既有模型
    if await load_model(settings) is None:
        await train_model(db, settings, now)
    return total + await add(attack_logs(now))
