# 系統架構

## 總覽

```mermaid
flowchart LR
  Browser[瀏覽器] -->|HTTP / WebSocket| Nginx
  Agent[日誌來源] -->|X-Ingest-Key| Nginx
  Nginx -->|靜態檔案| SPA[React SPA]
  Nginx -->|/api、/ws| API[FastAPI 後端]
  API --> PG[(PostgreSQL)]
  API <--> Redis[(Redis)]
  API -.->|選用| LLM[外部 LLM API]
```

後端是單一 FastAPI 程序，內部切成邊界明確的模組。偵測與解析是純函式庫，日後要拆成獨立 worker 時不必改寫。

## 元件

| 元件 | 職責 | 不負責 |
| --- | --- | --- |
| Nginx（`frontend` 容器） | 提供前端靜態檔、反向代理、安全標頭、請求大小上限 | 身分驗證 |
| FastAPI（`backend` 容器） | API、驗證與授權、匯入、偵測、報告、WebSocket | 提供靜態檔 |
| PostgreSQL | 所有持久資料，唯一的事實來源 | |
| Redis | JWT 撤銷清單、登入限流計數、即時訊息 pub/sub | 持久資料。清空 Redis 會讓已登出但未過期的 token 恢復有效，因此開啟 AOF |

## 主要流程

### 匯入與偵測

1. `POST /api/v1/ingest/files` 收到檔案，或 `POST /api/v1/ingest/logs` 收到 JSON 批次。
2. `parsers` 將每一行轉為 `NormalizedLog`。無法解析的行計入 `rejected_count`，並保留前 20 筆錯誤樣本。
3. **交易一**：寫入 `ingest_batches` 與 `log_entries`，批次狀態為 `pending`。
4. **交易二**：取得 PostgreSQL advisory lock，使偵測依序執行；載入批次時間範圍加上回看期間的日誌，呼叫 `detection`；upsert `security_events`、寫入 `event_logs`、建立警報、更新 `entity_risk_scores`，批次狀態改為 `completed`。
5. 交易提交後才發布即時訊息，避免前端收到尚未存在的資料。

交易二失敗時日誌不會遺失，批次狀態為 `failed`，可用 `POST /api/v1/ingest/batches/{id}/detect` 重跑。偵測屬 CPU 工作，必須在 thread pool 執行，不可阻塞 event loop。

請求會等到偵測完成才回應。MVP 有批次大小上限，因此不引入工作佇列。

### 去重規則

- **檔案**：以 SHA-256 判斷，同一檔案第二次匯入回傳 409。
- **單行日誌**：不去重。完全相同的多行可能正是大量請求攻擊的證據。
- **事件**：`dedup_key` 為 `規則:實體:觸發日誌所在的 UTC 小時`。同鍵再次出現時合併：分數與 `last_seen` 取較大值，`first_seen` 取較小值，`event_count` 依 `event_logs` 重新計算。因此重跑偵測不會產生重複事件。
- **警報**：每個事件對應一則警報。事件的風險等級升高時，已解決或已關閉的警報會由系統改回 `investigating` 並留下處理紀錄；標記為誤報的警報不受影響。

### 即時更新

後端在提交後將訊息發布到 Redis 頻道 `sentinel:realtime`，每個後端程序訂閱後轉送給自己的 WebSocket 連線。訊息只作為通知，前端收到後使對應的查詢快取失效並重新取得資料。斷線重連後也必須重新取得，因為漏掉的訊息不會重送。

### AI 查詢

1. 使用者輸入自然語言問題。
2. Adapter 將問題轉為 `EventFilter`，經 Pydantic 驗證。LLM 不會產生 SQL，也不能直接存取資料庫。
3. 後端以該篩選條件查詢，再將有限筆數的結果交給 adapter 產生回答。
4. 回應同時包含回答、實際使用的篩選條件與引用的事件 ID，讓使用者能核對。

模擬模式以關鍵字解析與範本產生回答，內容來自真實查詢結果，並在介面標示為模擬模式。

## 技術版本

查詢日期 2026-12-27。後端套件已確認能在 Python 3.13 下解析出一組互不衝突的版本；實際鎖定檔由後端實作提交。

| 範圍 | 套件與版本 |
| --- | --- |
| 執行環境 | Python 3.13、Node.js 24（開發最低 22.22.2） |
| 後端 | FastAPI 0.169、Pydantic 2.14、pydantic-settings 2.16、SQLAlchemy 2.1、Alembic 1.20、asyncpg 0.32、redis 8.2、Uvicorn 0.58、PyJWT 2.15、argon2-cffi 25.1、python-multipart 0.0.37、structlog 26.1 |
| 分析與報告 | scikit-learn 1.10、pandas 3.1、NumPy 2.5、ReportLab 5.2 |
| 後端測試 | pytest 9.2、pytest-asyncio 1.5、httpx 0.29 |
| 前端 | React 19.3、TypeScript 6.0、Vite 8.4、Tailwind CSS 4.3、ECharts 6.1、React Router 8.5、TanStack Query 5.108、Vitest 5.1 |
| 映像檔 | `postgres:18-alpine`、`redis:8.12-alpine`、`nginx:1.30-alpine`、`node:24-alpine`、`python:3.13-slim` |

選版說明：

- **TypeScript 6.0 而非 7.1**：typescript-eslint 8.77 要求 TypeScript 低於 6.1。
- **PostgreSQL 18 而非 19**：19.0 剛發布，先採用已有多個修正版的 18。
- **PostgreSQL 18 的掛載點**是 `/var/lib/postgresql`，與舊版不同。

## 設計取捨

| 決定 | 理由 | 何時重新考慮 |
| --- | --- | --- |
| 單體後端，不用工作佇列 | 部署與除錯簡單，批次大小有上限 | 匯入超過 60 秒，或需要持續高流量收集 |
| 偵測引擎無狀態，每次由資料庫載入回看期間 | 結果可重現，亂序日誌也能正確處理 | 回看資料量超出記憶體 |
| 每日報告由後端程序內的背景工作產生 | 不需要排程服務；重新啟動後會補上最近 7 天 | 後端改為多個程序時，改用獨立排程 |
| 報告存 JSON 快照，下載時才轉成 PDF 或 CSV | 不需管理檔案，兩種格式的數字必定一致 | 報告大到無法即時轉換 |
| 列舉值以文字加 CHECK 限制 | 比 PostgreSQL ENUM 容易遷移 | |
