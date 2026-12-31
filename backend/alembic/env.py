import asyncio

from alembic import context
from sqlalchemy import Connection

from app.core.config import get_settings
from app.db.session import create_engine
from app.models import Base


def run_migrations(connection: Connection) -> None:
    context.configure(connection=connection, target_metadata=Base.metadata)
    with context.begin_transaction():
        context.run_migrations()


async def main() -> None:
    engine = create_engine(get_settings())
    async with engine.connect() as connection:
        await connection.run_sync(run_migrations)
    await engine.dispose()


if context.is_offline_mode():
    raise SystemExit("不支援離線產生 SQL，請連接資料庫後執行")
asyncio.run(main())
