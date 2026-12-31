"""維運指令：python -m app.cli init | seed-demo | train-model"""

import argparse
import asyncio
from datetime import UTC, datetime

import structlog

from app.core.config import get_settings
from app.core.logging import configure_logging
from app.core.redis import create_redis
from app.db.session import create_engine, create_session_factory
from app.services.baseline import train_model
from app.services.demo import seed_demo
from app.services.users import ensure_admin

log = structlog.get_logger("app.cli")


async def run(command: str) -> None:
    settings = get_settings()
    configure_logging(settings.log_level)
    engine = create_engine(settings)
    redis = create_redis(settings)
    try:
        async with create_session_factory(engine)() as db:
            if command == "init":
                log.info("initialized", admin_created=await ensure_admin(db, settings))
            elif command == "seed-demo":
                log.info("demo_logs_seeded", created=await seed_demo(db, redis, settings))
            else:
                version = await train_model(db, settings, datetime.now(UTC))
                if version is None:
                    log.warning("not_enough_logs_to_train")
                else:
                    log.info("model_trained", version=version)
    finally:
        await redis.aclose()
        await engine.dispose()


def main() -> None:
    parser = argparse.ArgumentParser(description="Sentinel AI 維運指令")
    parser.add_argument(
        "command",
        choices=["init", "seed-demo", "train-model"],
        help="init：建立管理員；seed-demo：匯入合成示範日誌；train-model：訓練行為基準模型",
    )
    asyncio.run(run(parser.parse_args().command))


if __name__ == "__main__":
    main()
