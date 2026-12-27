# Sentinel AI

企業級 AI 資安監控平台（AI Security Operations Center，AI SOC）。收集與解析安全日誌、以規則及機器學習偵測威脅、計算風險分數，並透過 AI 分析助手解釋事件與產生報告。

## 目前狀態

專案處於架構設計階段。目前可啟動 PostgreSQL、Redis 與一個前端入口頁。後端、日誌分析、偵測與儀表板尚未實作。

## 啟動

需要 Docker 與 Docker Compose。

```sh
./scripts/init-env.sh        # 產生含隨機密碼的 .env
docker compose up -d --build
```

開啟 <http://localhost:8080>。後端加入前，頁面會顯示「無法連線」。

Windows 請在 Git Bash 或 WSL 執行腳本，或自行將 `.env.example` 複製為 `.env` 並填入空白的密碼欄位。

## 前端開發

需要 Node.js 22.22.2 以上版本。

```sh
cd frontend
npm ci
npm run dev        # 將 /api 與 /ws 代理到 localhost:8000
npm test
npm run lint
npm run build
```

### 瀏覽器測試

測試會連到真正的後端，並修改警報狀態，請只對測試資料庫執行。先啟動後端，寫入測試用的合成事件，再啟動前端：

```sh
cd backend && uv run python -m tests.insights.seed
cd ../frontend && npm run build && npm run preview &
E2E_PASSWORD=<管理員密碼> npm run e2e
```

### 儀表板與 AI 的整合測試

需要 PostgreSQL 與 Redis。資料庫會被清空，名稱必須以 `_test` 結尾；沒有設定網址時會略過這些測試。

```sh
cd backend
TEST_DATABASE_URL=postgresql+asyncpg://… TEST_REDIS_URL=redis://… uv run pytest
```

## AI 助手

預設為模擬模式，依平台資料與固定規則回答，不需要金鑰，也不會對外連線。要使用語言模型，請在 `.env` 設定：

| `LLM_PROVIDER` | 需要的設定 |
| --- | --- |
| `anthropic` | `LLM_API_KEY`，可用 `LLM_MODEL` 更換模型 |
| `openai_compatible` | `LLM_BASE_URL`、`LLM_MODEL`，視服務需要設定 `LLM_API_KEY` |

啟用後，問題與相關事件（包含 IP、帳號與處理紀錄）會傳送給該供應商。送出前會遮蔽常見格式的密碼與 token，但無法保證完全遮蔽。

## 文件

- [需求規格](docs/requirements.md)
- [系統架構](docs/architecture.md)
- [模組邊界與偵測規則](docs/modules.md)
- [API 契約](docs/api.md)
- [資料庫結構](docs/database.md)
- [安全設計](docs/security.md)
