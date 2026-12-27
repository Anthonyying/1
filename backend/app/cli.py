"""維運指令：python -m app.cli init | seed-demo"""

import argparse
import asyncio

import structlog

from app.core.config import get_settings
from app.core.logging import configure_logging
from app.db.session import create_engine, create_session_factory
from app.services.demo import seed_demo
from app.services.users import ensure_admin

log = structlog.get_logger("app.cli")


async def run(command: str) -> None:
    settings = get_settings()
    configure_logging(settings.log_level)
    engine = create_engine(settings)
    try:
        async with create_session_factory(engine)() as db:
            if command == "init":
                log.info("initialized", admin_created=await ensure_admin(db, settings))
            else:
                log.info("demo_logs_seeded", created=await seed_demo(db))
    finally:
        await engine.dispose()


def main() -> None:
    parser = argparse.ArgumentParser(description="Sentinel AI 維運指令")
    parser.add_argument(
        "command", choices=["init", "seed-demo"], help="init：建立管理員；seed-demo：合成示範日誌"
    )
    asyncio.run(run(parser.parse_args().command))


if __name__ == "__main__":
    main()
