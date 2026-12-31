# API 契約

基底路徑為 `/api/v1`。FastAPI 在 `/api/v1/docs` 提供依程式碼產生的完整文件（頁面需要連到 cdn.jsdelivr.net）；本文件是各模組並行開發的共同約定。

## 共同規則

- 驗證使用 `Authorization: Bearer <token>`。
- 時間一律為帶時區的 ISO 8601 UTC，由前端轉為當地時間。
- 列表參數為 `page`（從 1 起）與 `page_size`（預設 20，上限 100），回應為 `{"items": [], "total": 0, "page": 1, "page_size": 20}`。
- 時間範圍使用 `from`（含）與 `to`（不含）。
- 每個回應都有 `X-Request-ID` 標頭。

錯誤格式：

```json
{"error": {"code": "invalid_transition", "message": "已關閉的警報不能直接改為已解決", "details": null, "request_id": "…"}}
```

| 狀態碼 | `code` |
| --- | --- |
| 400 | `bad_request` |
| 401 | `invalid_credentials`、`token_invalid` |
| 403 | `forbidden` |
| 404 | `not_found` |
| 409 | `conflict`、`duplicate_import`、`invalid_transition` |
| 413 | `payload_too_large` |
| 422 | `validation_error`，`details` 為欄位錯誤陣列 |
| 429 | `rate_limited`，附 `Retry-After` |
| 502 | `llm_unavailable` |
| 500 | `internal_error`，不含內部細節 |
| 503 | `service_unavailable`，PostgreSQL 或 Redis 無法連線 |

## 端點

權限欄：公開、登入（任何已登入使用者）、管理員、金鑰（`X-Ingest-Key`）。

### 系統與身分

| 方法與路徑 | 權限 | 說明 |
| --- | --- | --- |
| `GET /health` | 公開 | 檢查資料庫與 Redis，異常時回 503 |
| `POST /auth/login` | 公開 | JSON `{username, password}`，回傳 `{access_token, token_type, expires_in, user}` |
| `POST /auth/logout` | 登入 | 撤銷目前的 token |
| `GET /auth/me` | 登入 | 目前使用者 |
| `POST /auth/change-password` | 登入 | 需提供舊密碼；成功後所有既有 token 失效 |
| `GET /users`、`POST /users` | 管理員 | 列表、建立：`{username, display_name, password, role?}`，密碼至少 12 個字元 |
| `GET /users/assignable` | 登入 | 可指派的啟用中使用者，只含 `id` 與 `display_name` |
| `PATCH /users/{id}` | 管理員 | 修改角色、顯示名稱、啟用狀態或重設密碼；不可停用或降級最後一位管理員 |
| `GET /audit-logs` | 管理員 | 篩選：`actor_id`、`action`、`from`、`to` |

### 日誌

| 方法與路徑 | 權限 | 說明 |
| --- | --- | --- |
| `POST /ingest/files` | 管理員 | multipart：`file`、`source_type`、`timezone`（IANA 名稱，預設 UTC） |
| `POST /ingest/logs` | 管理員或金鑰 | `{source_type, timezone, lines: []}`，最多 5,000 行 |
| `GET /ingest/batches` | 登入 | 匯入紀錄 |
| `POST /ingest/batches/{id}/detect` | 管理員 | 重新執行失敗的偵測 |
| `GET /logs`、`GET /logs/{id}` | 登入 | 篩選：`source_type`、`category`、`outcome`、`source_ip`、`username`、`q`、`from`、`to` |

匯入成功回 201，重新偵測回 200，內容為批次加上 `detection`：

```json
{"id": "…", "source_type": "ssh", "filename": "auth.log", "status": "completed", "accepted_count": 21, "rejected_count": 1, "error_samples": [{"line": 22, "message": "…"}], "created_by": {"id": "…", "display_name": "…"}, "created_at": "…", "completed_at": "…", "detection": {"event_count": 1, "new_alert_count": 1, "model_version": null}}
```

- 回應會等到偵測完成。偵測失敗時日誌仍會保留，`status` 為 `failed`，`detection` 為 `null`，可重新執行偵測。
- `model_version` 為 `null` 代表沒有基準模型，只執行規則。
- 貼上的日誌行沒有 `filename`；以金鑰送入時 `created_by` 為 `null`。
- 沒有任何一行可以解析時回 422，且不留下紀錄，可改選來源類型後重新匯入同一個檔案。
- `GET /ingest/batches` 為相同欄位但不含 `detection`，由新到舊排列。

### 事件與警報

| 方法與路徑 | 權限 | 說明 |
| --- | --- | --- |
| `GET /events`、`GET /events/{id}` | 登入 | 篩選：`event_type`、`severity`（可重複）、`source_ip`、`username`、`q`、`from`、`to` |
| `GET /events/{id}/logs` | 登入 | 證據日誌 |
| `GET /alerts`、`GET /alerts/{id}` | 登入 | 事件篩選條件，加上 `status`（可重複）、`assignee_id`、`is_false_positive`；`sort` 可為 `created_at`（預設遞減）、`updated_at`、`last_seen`、`risk_score`、`status`，前加 `-` 為遞減 |
| `PATCH /alerts/{id}` | 登入 | `{status?, assignee_id?}` |
| `PUT /alerts/{id}/false-positive` | 登入 | `{value, reason}` |
| `GET /alerts/{id}/notes`、`POST /alerts/{id}/notes` | 登入 | 處理紀錄；新增時送出 `{body}` |
| `GET /risk/entities` | 登入 | `entity_type=ip` 或 `user`，依分數排序；項目為 `{entity_type, entity_value, score, severity, event_count, last_seen}` |

`from` 與 `to` 在日誌比對 `occurred_at`，在事件比對 `last_seen`，在警報比對 `created_at`。

警報回應包含警報本身的欄位（`id`、`event_id`、`status`、`is_false_positive`、`assignee`、`created_at`、`updated_at`、`resolved_at`），並展開所屬事件的 `event_type`、`detector`、`rule_id`、`title`、`severity`、`risk_score`、`confidence`、`source_ip`、`username`、`first_seen`、`last_seen`、`event_count`、`reasons`、`mitre_technique`。`assignee` 與處理紀錄的 `author` 為 `{id, display_name}` 或 `null`。

警報狀態轉換：

| 目前狀態 | 可轉為 |
| --- | --- |
| `open` | `investigating`、`resolved` |
| `investigating` | `open`、`resolved` |
| `resolved` | `investigating`、`closed` |
| `closed` | `investigating`（僅管理員） |

標記誤報會將警報設為 `closed`，並使事件不再計入實體風險。取消標記時改回 `investigating`。仍標記為誤報的警報不能以 `PATCH` 變更狀態。

### 儀表板

皆需登入，並接受 `from` 與 `to`，預設為最近 24 小時。

| 方法與路徑 | 回應 |
| --- | --- |
| `GET /dashboard/summary` | `{total_events, previous_events, by_severity: {low, medium, high, critical}, open_alerts, open_critical_alerts, log_count}` |
| `GET /dashboard/traffic` | `{interval, points: [{ts, requests, bytes_in, bytes_out}]}` |
| `GET /dashboard/logins` | `{interval, points: [{ts, success, failure, anomalous}]}` |
| `GET /dashboard/threat-types` | `[{event_type, count}]` |
| `GET /dashboard/timeline` | 最近的事件，預設 50 筆，`limit` 最多 500；含 `alert_id` 與 `alert_status`，沒有警報時為 `null` |

`interval` 由後端依範圍決定：6 小時內為 `5m`，7 天內為 `1h`，其餘為 `1d`。沒有資料的時段必須補 0。時段從 `from` 起算；標記為誤報的事件不列入統計。`previous_events` 是前一段相同長度期間的事件數，`open_alerts` 不受時間範圍限制。

### AI

皆需登入，每位使用者每分鐘 10 次。

| 方法與路徑 | 說明 |
| --- | --- |
| `GET /ai/status` | `{provider, model, is_mock}` |
| `POST /ai/query` | `{question, history?}`，`history` 為同一段對話先前的內容，最多 10 則。回傳 `{answer, filters, event_ids, sources, provider, model, is_mock}` |
| `POST /ai/events/{id}/analysis` | 回傳 `{summary, explanation, risk_assessment, recommendations: [], provider, model, is_mock}` |
| `POST /ai/logs/analysis` | `{log_ids}`，1 至 50 筆，回應同上；任何一筆不存在時回 404 |

### 報告

| 方法與路徑 | 權限 | 說明 |
| --- | --- | --- |
| `GET /reports`、`GET /reports/{id}` | 登入 | 列表（可用 `type` 篩選）、內容 |
| `POST /reports` | 登入 | `{type, from, to, timezone?}`，範圍最長 31 天，`daily` 最長 1 天 |
| `GET /reports/{id}/download?format=pdf` | 登入 | `format` 為 `pdf` 或 `csv` |

`timezone` 為 IANA 名稱，決定標題日期與報告內顯示的時間，預設為 `APP_TIMEZONE`。`to` 晚於目前時間時以目前時間為準。

列表項目為 `{id, type, title, period_start, period_end, created_by, created_at}`，`created_by` 為 `null` 代表系統自動產生。內容另含：

| 欄位 | 說明 |
| --- | --- |
| `timezone`、`summary` | 顯示時區、文字摘要 |
| `warnings` | 影響解讀的事項，例如期間內有日誌尚未完成偵測 |
| `metrics` | `[{label, value, type}]` |
| `sections` | `[{title, note, chart, columns: [{key, label, type}], rows: []}]`；`chart` 為 `line`、`stacked` 或 `null`，有圖表時第一欄為時間 |

`type` 說明值的意義（`text`、`number`、`bytes`、`percent`、`time`、`severity`、`event_type`、`detector`、`alert_status`），由網頁、PDF 與 CSV 各自轉為文字。報告是產生當下的快照，之後匯入的日誌或標記的誤報不會改變它。

## WebSocket

路徑為 `/ws`，不在 `/api/v1` 之下。

1. 連線後 5 秒內送出 `{"type": "auth", "token": "…"}`。
2. 成功時收到 `{"type": "auth.ok"}`，失敗或逾時以代碼 4401 關閉。
3. 伺服器送出 `{"type": "alert.created", "ts": "…", "data": {"id": "…", "severity": "high", "title": "…"}}`。

| 類型 | `data` |
| --- | --- |
| `event.created` | `id`、`event_type`、`severity`、`title` |
| `alert.created` | `id`、`severity`、`title` |
| `alert.updated` | `id`、`status`、`is_false_positive` |

伺服器每 30 秒送出 `{"type": "ping"}`，並在 token 到期或被撤銷後最多 30 秒內以 4401 關閉連線。
