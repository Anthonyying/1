# 資料庫結構

目標為 PostgreSQL 18。以下 DDL 是設計契約；實作後以 Alembic 遷移為準，兩者不同時須同步更新本文件。

## 關聯

```mermaid
erDiagram
  roles ||--o{ users : ""
  users ||--o{ ingest_batches : "匯入"
  ingest_batches ||--o{ log_entries : ""
  log_entries ||--o{ event_logs : ""
  security_events ||--o{ event_logs : "證據"
  security_events ||--o| alerts : ""
  alerts ||--o{ alert_notes : ""
  users ||--o{ alerts : "負責"
  users ||--o{ reports : ""
  users ||--o{ ai_analyses : ""
  users ||--o{ audit_logs : ""
```

## 慣例

- 主鍵為 UUID，時間為 `timestamptz`，一律以 UTC 寫入。
- 使用者只能停用，不可刪除，以保留審計與處理紀錄的關聯。
- `updated_at` 由應用程式更新。

## DDL

```sql
CREATE TABLE roles (
  id          smallint PRIMARY KEY,
  name        text NOT NULL UNIQUE CHECK (name IN ('admin', 'user')),
  description text NOT NULL
);

CREATE TABLE users (
  id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  username          text NOT NULL CHECK (username = lower(username)),
  display_name      text NOT NULL,
  password_hash     text NOT NULL,
  role_id           smallint NOT NULL REFERENCES roles (id),
  is_active         boolean NOT NULL DEFAULT true,
  token_valid_after timestamptz NOT NULL DEFAULT now(),
  last_login_at     timestamptz,
  created_at        timestamptz NOT NULL DEFAULT now(),
  updated_at        timestamptz NOT NULL DEFAULT now(),
  UNIQUE (username)
);

CREATE TABLE ingest_batches (
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  created_by     uuid REFERENCES users (id),   -- 以金鑰送入時為 NULL
  source_type    text NOT NULL CHECK (source_type IN ('linux_syslog', 'ssh', 'web', 'windows', 'generic')),
  filename       text,
  content_sha256 char(64) UNIQUE,              -- 只有檔案匯入才填
  status         text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'completed', 'failed')),
  accepted_count integer NOT NULL DEFAULT 0 CHECK (accepted_count >= 0),
  rejected_count integer NOT NULL DEFAULT 0 CHECK (rejected_count >= 0),
  error_samples  jsonb NOT NULL DEFAULT '[]',
  created_at     timestamptz NOT NULL DEFAULT now(),
  completed_at   timestamptz
);

CREATE TABLE log_entries (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  batch_id    uuid NOT NULL REFERENCES ingest_batches (id),
  occurred_at timestamptz NOT NULL,
  ingested_at timestamptz NOT NULL DEFAULT now(),
  source_type text NOT NULL CHECK (source_type IN ('linux_syslog', 'ssh', 'web', 'windows', 'generic')),
  category    text NOT NULL CHECK (category IN ('auth', 'web', 'system', 'network', 'process', 'other')),
  action      text NOT NULL,
  outcome     text NOT NULL CHECK (outcome IN ('success', 'failure', 'unknown')),
  hostname    text,
  source_ip   inet,
  dest_ip     inet,
  dest_port   integer CHECK (dest_port BETWEEN 0 AND 65535),
  username    text,
  http_method text,
  http_path   text,
  http_status smallint,
  user_agent  text,
  bytes_in    bigint CHECK (bytes_in >= 0),
  bytes_out   bigint CHECK (bytes_out >= 0),
  process     text,
  event_code  text,
  message     text NOT NULL,
  raw         text NOT NULL,
  attributes  jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX ix_log_entries_occurred_at ON log_entries (occurred_at DESC);
CREATE INDEX ix_log_entries_source_ip ON log_entries (source_ip, occurred_at DESC);
CREATE INDEX ix_log_entries_username ON log_entries (username, occurred_at DESC);
CREATE INDEX ix_log_entries_batch_id ON log_entries (batch_id);
CREATE INDEX ix_log_entries_auth ON log_entries (occurred_at DESC) WHERE category = 'auth';

CREATE TABLE security_events (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  dedup_key       text NOT NULL UNIQUE,
  event_type      text NOT NULL CHECK (event_type IN ('brute_force', 'anomalous_login', 'suspicious_ip', 'request_flood', 'traffic_anomaly', 'behavior_anomaly')),
  detector        text NOT NULL CHECK (detector IN ('rule', 'ml', 'hybrid')),
  rule_id         text NOT NULL,
  model_version   text,
  title           text NOT NULL,
  risk_score      smallint NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
  severity        text NOT NULL GENERATED ALWAYS AS (
                    CASE WHEN risk_score >= 90 THEN 'critical'
                         WHEN risk_score >= 70 THEN 'high'
                         WHEN risk_score >= 40 THEN 'medium'
                         ELSE 'low' END) STORED,
  confidence      real NOT NULL CHECK (confidence BETWEEN 0 AND 1),
  source_ip       inet,
  username        text,
  first_seen      timestamptz NOT NULL,
  last_seen       timestamptz NOT NULL,
  event_count     integer NOT NULL CHECK (event_count > 0),
  reasons         jsonb NOT NULL,
  mitre_technique text,
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now(),
  CHECK (first_seen <= last_seen)
);
CREATE INDEX ix_security_events_last_seen ON security_events (last_seen DESC);
CREATE INDEX ix_security_events_severity ON security_events (severity, last_seen DESC);
CREATE INDEX ix_security_events_source_ip ON security_events (source_ip, last_seen DESC);
CREATE INDEX ix_security_events_username ON security_events (username, last_seen DESC);

CREATE TABLE event_logs (
  event_id uuid NOT NULL REFERENCES security_events (id) ON DELETE CASCADE,
  log_id   uuid NOT NULL REFERENCES log_entries (id) ON DELETE CASCADE,
  PRIMARY KEY (event_id, log_id)
);
CREATE INDEX ix_event_logs_log_id ON event_logs (log_id);

CREATE TABLE alerts (
  id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  event_id          uuid NOT NULL UNIQUE REFERENCES security_events (id),
  status            text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'investigating', 'resolved', 'closed')),
  is_false_positive boolean NOT NULL DEFAULT false,
  assignee_id       uuid REFERENCES users (id),
  created_at        timestamptz NOT NULL DEFAULT now(),
  updated_at        timestamptz NOT NULL DEFAULT now(),
  resolved_at       timestamptz,
  CHECK (NOT is_false_positive OR status = 'closed')
);
CREATE INDEX ix_alerts_status ON alerts (status, created_at DESC);
CREATE INDEX ix_alerts_assignee_id ON alerts (assignee_id);

CREATE TABLE alert_notes (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  alert_id   uuid NOT NULL REFERENCES alerts (id) ON DELETE CASCADE,
  author_id  uuid REFERENCES users (id),       -- 系統動作為 NULL
  kind       text NOT NULL CHECK (kind IN ('note', 'status_change', 'assignment', 'false_positive')),
  body       text NOT NULL DEFAULT '',
  old_value  text,
  new_value  text,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ix_alert_notes_alert_id ON alert_notes (alert_id, created_at);

CREATE TABLE entity_risk_scores (
  entity_type  text NOT NULL CHECK (entity_type IN ('ip', 'user')),
  entity_value text NOT NULL,
  score        smallint NOT NULL CHECK (score BETWEEN 0 AND 100),
  event_count  integer NOT NULL,
  last_seen    timestamptz NOT NULL,
  computed_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (entity_type, entity_value)
);
CREATE INDEX ix_entity_risk_scores_score ON entity_risk_scores (entity_type, score DESC);

CREATE TABLE ai_analyses (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id    uuid NOT NULL REFERENCES users (id),
  event_id   uuid REFERENCES security_events (id) ON DELETE CASCADE,
  kind       text NOT NULL CHECK (kind IN ('query', 'event', 'logs')),
  request    jsonb NOT NULL,
  response   jsonb NOT NULL,
  provider   text NOT NULL,
  model      text,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ix_ai_analyses_event_id ON ai_analyses (event_id, created_at DESC);

CREATE TABLE reports (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  report_type  text NOT NULL CHECK (report_type IN ('daily', 'threat', 'abnormal_login', 'ip_risk')),
  title        text NOT NULL,
  period_start timestamptz NOT NULL,
  period_end   timestamptz NOT NULL,
  data         jsonb NOT NULL,
  created_by   uuid REFERENCES users (id),
  created_at   timestamptz NOT NULL DEFAULT now(),
  CHECK (period_start < period_end)
);
CREATE INDEX ix_reports_created_at ON reports (created_at DESC);

CREATE TABLE audit_logs (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  actor_id    uuid REFERENCES users (id),      -- 登入失敗等匿名動作為 NULL
  action      text NOT NULL,                   -- 例如 auth.login、alert.update
  target_type text,
  target_id   text,
  outcome     text NOT NULL CHECK (outcome IN ('success', 'failure')),
  ip_address  inet,
  request_id  text,
  details     jsonb NOT NULL DEFAULT '{}',
  created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ix_audit_logs_created_at ON audit_logs (created_at DESC);
CREATE INDEX ix_audit_logs_actor_id ON audit_logs (actor_id, created_at DESC);

CREATE FUNCTION reject_audit_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'audit_logs is append-only';
END;
$$;
CREATE TRIGGER audit_logs_append_only
  BEFORE UPDATE OR DELETE OR TRUNCATE ON audit_logs
  FOR EACH STATEMENT EXECUTE FUNCTION reject_audit_change();
```

## 設計說明

- **`severity` 是產生欄位**，由 `risk_score` 計算，因此兩者不可能不一致。SQLAlchemy 以 `Computed` 宣告，寫入時不可帶值。
- **`event_logs` 隨日誌刪除**：清除過期日誌後，事件仍保留摘要、理由與計數，但不再能查看原始證據。
- **審計觸發器**防止應用程式錯誤或遺漏，無法防止擁有資料庫管理權限的人。

## 初始與測試資料

- 遷移只建立 `roles` 的兩筆資料：1 為 `admin`，2 為 `user`。
- 後端啟動時若沒有任何使用者，依 `ADMIN_USERNAME` 與 `ADMIN_PASSWORD` 建立管理員。
- 示範資料由獨立指令產生合成日誌，並走正式的匯入與偵測流程，不直接寫入事件或警報。IP 只使用 RFC 5737 文件用網段與私有網段。
