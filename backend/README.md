# 後端

FastAPI 後端的位置。目前已有日誌解析（`app/parsers/`）與威脅偵測（`app/detection/`），API 尚未加入。

- 目錄與介面：[docs/modules.md](../docs/modules.md)
- API 契約：[docs/api.md](../docs/api.md)
- 資料表：[docs/database.md](../docs/database.md)

加入 `Dockerfile` 時須符合 `docker-compose.yml` 的約定：監聽 8000 埠、提供 `GET /api/v1/health`、以 `/app` 為工作目錄，並移除 `backend` 服務的 `profiles` 設定。
