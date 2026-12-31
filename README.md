# Sentinel AI

企業級 AI 資安監控平台（AI Security Operations Center，AI SOC）。收集與解析安全日誌、以規則及機器學習偵測威脅、計算風險分數，並透過 AI 分析助手解釋事件與產生報告。

## 目前狀態

已完成：

- 後端：登入登出、角色權限、使用者管理、審計日誌、日誌與事件查詢、警報處理與即時通知
- 網頁：監控儀表板、警報管理與指派、日誌搜尋與匯入、AI 助手、報告中心、使用者管理、審計日誌與變更密碼
- 報告：每日安全、威脅分析、異常登入與 IP 風險，可匯出 PDF 與 CSV；每日安全報告會在隔天自動產生

尚未完成：日誌匯入的後端端點與威脅偵測。匯入頁已依 `docs/api.md` 完成，在端點加入前會顯示錯誤。在偵測功能接上之前，事件與警報列表會是空的，報告也只有登入與流量的數字。

## 啟動

需要 Docker 與 Docker Compose。

```sh
./scripts/init-env.sh        # 產生含隨機密碼的 .env
docker compose up -d --build
```

後端啟動時會自動套用資料庫遷移，並以 `.env` 的 `ADMIN_USERNAME` 與 `ADMIN_PASSWORD` 建立管理員。

- 網頁：<http://localhost:8080>
- API 文件：<http://localhost:8080/api/v1/docs>

匯入合成示範日誌並執行偵測，會產生事件與警報，並在沒有模型時訓練行為模型（可重複執行，不會重複寫入）：

```sh
docker compose exec backend python -m app.cli seed-demo
```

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

後端的單元與整合測試見 [backend/README.md](backend/README.md)。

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
