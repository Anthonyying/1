#!/bin/sh
# 套用資料庫遷移、確認管理員存在，再啟動 API。
set -eu
alembic upgrade head
python -m app.cli init
exec uvicorn app.main:create_app --factory --host 0.0.0.0 --port 8000 --no-access-log
