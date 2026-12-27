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

## 文件

- [需求規格](docs/requirements.md)
- [系統架構](docs/architecture.md)
- [模組邊界與偵測規則](docs/modules.md)
- [API 契約](docs/api.md)
- [資料庫結構](docs/database.md)
- [安全設計](docs/security.md)
