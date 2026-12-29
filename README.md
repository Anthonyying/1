# Sentinel AI

企業級 AI 資安監控平台（AI Security Operations Center，AI SOC）。收集與解析安全日誌、以規則及機器學習偵測威脅、計算風險分數，並透過 AI 分析助手解釋事件與產生報告。

## 目前狀態

已完成後端基礎：登入登出、角色權限、使用者管理、審計日誌、日誌與事件查詢、警報處理，以及即時通知。

尚未完成：日誌匯入、威脅偵測、儀表板、AI 分析與報告。在偵測功能接上之前，事件與警報列表會是空的。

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

## 文件

- [需求規格](docs/requirements.md)
- [系統架構](docs/architecture.md)
- [模組邊界與偵測規則](docs/modules.md)
- [API 契約](docs/api.md)
- [資料庫結構](docs/database.md)
- [安全設計](docs/security.md)
