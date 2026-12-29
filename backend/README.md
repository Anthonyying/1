# 後端

FastAPI 後端。介面約定見 [模組邊界](../docs/modules.md)、[API 契約](../docs/api.md)與[資料表](../docs/database.md)。

## 本機開發

需要 Python 3.13、[uv](https://docs.astral.sh/uv/)，以及 PostgreSQL 18 與 Redis 8。Compose 中的資料庫不對主機開放，因此另外啟動開發用容器：

```sh
docker run -d --name sentinel-dev-pg -p 127.0.0.1:55432:5432 \
  -e POSTGRES_USER=sentinel -e POSTGRES_PASSWORD=dev-only -e POSTGRES_DB=sentinel postgres:18-alpine
docker run -d --name sentinel-dev-redis -p 127.0.0.1:56379:6379 redis:8.12-alpine

cd backend
uv sync
export DATABASE_URL=postgresql+asyncpg://sentinel:dev-only@127.0.0.1:55432/sentinel
export REDIS_URL=redis://127.0.0.1:56379/0
export JWT_SECRET=$(openssl rand -hex 32)
export ADMIN_PASSWORD=<至少 12 個字元>

uv run alembic upgrade head
uv run python -m app.cli init         # 沒有任何使用者時建立管理員
uv run python -m app.cli seed-demo    # 選用：匯入合成示範日誌並執行偵測
uv run python -m app.cli train-model  # 選用：以最近 14 天的日誌訓練行為模型
uv run uvicorn app.main:create_app --factory --reload
```

## 測試

整合測試使用真正的 PostgreSQL 與 Redis。每個測試會建立並刪除自己的資料庫，不會動到 `TEST_DATABASE_URL` 指定的資料庫內容；Redis 則會清除測試所用編號中 `auth:` 開頭的鍵。

```sh
export TEST_DATABASE_URL=$DATABASE_URL TEST_REDIS_URL=$REDIS_URL
uv run pytest -n 4 --cov=app
uv run pytest tests/unit              # 不需要資料庫
uv run ruff check . && uv run ruff format --check .
```

## 修改資料表

修改 `app/models/` 後執行 `uv run alembic revision --autogenerate --rev-id 0002 -m "說明"`。Alembic 不會偵測 CHECK 限制的變動，須自行加入遷移，並同步更新 `docs/database.md`。
