# 模組邊界

## 目錄

```text
backend/
  pyproject.toml  Dockerfile  alembic.ini
  alembic/                資料庫遷移
  app/
    cli.py                init、seed-demo 與 train-model 指令
    main.py               建立 FastAPI 應用、中介層與錯誤處理
    core/                 設定、安全、日誌、Redis、共用列舉值
    db/                   engine 與 session
    models/               SQLAlchemy 模型
    schemas/              Pydantic 請求與回應
    api/v1/               路由：只處理 HTTP、權限與輸入驗證
    services/             商業流程與交易邊界
    parsers/              日誌解析（純 Python）
    detection/            規則、機器學習與評分（純 Python）
    ai/                   LLM adapter
    reports/              報告彙整與 PDF、CSV 轉換
  tests/{unit,integration,detection}/
  var/models/             執行期模型檔，不進版本控制
frontend/
  nginx/                  Nginx 設定
  src/{api,components,features,lib}/
```

## 相依規則

| 模組 | 可以匯入 | 不可以匯入 |
| --- | --- | --- |
| `api` | `schemas`、`services`、`core` | `models`、`detection`、`parsers` |
| `services` | 其他所有後端模組 | `api` |
| `parsers` | 標準函式庫、`detection.types` | FastAPI、SQLAlchemy、`services` |
| `detection` | NumPy、pandas、scikit-learn | FastAPI、SQLAlchemy、`parsers`、`services` |
| `ai` | Pydantic、httpx、`core` 的設定 | `models`、`db`、`services` |
| `reports` | ReportLab、`schemas`、`core` 的列舉值 | `db`、`models`、`services`、`api` |

交易只在 `services` 開始與提交。

## 共用列舉值

| 名稱 | 值 |
| --- | --- |
| `role` | `admin`、`user` |
| `source_type` | `linux_syslog`、`ssh`、`web`、`windows`、`generic` |
| `category` | `auth`、`web`、`system`、`network`、`process`、`other` |
| `outcome` | `success`、`failure`、`unknown` |
| `event_type` | `brute_force`、`anomalous_login`、`suspicious_ip`、`request_flood`、`traffic_anomaly`、`behavior_anomaly` |
| `detector` | `rule`、`ml`、`hybrid` |
| `severity` | `low`、`medium`、`high`、`critical` |
| `alert_status` | `open`、`investigating`、`resolved`、`closed` |
| `report_type` | `daily`、`threat`、`abnormal_login`、`ip_risk` |

## 解析介面

```python
@dataclass(frozen=True, slots=True)
class NormalizedLog:
    id: UUID
    occurred_at: datetime          # 必須帶時區，統一為 UTC
    source_type: str
    category: str
    action: str                    # 例如 login、http_request、process_start
    outcome: str
    message: str
    raw: str
    hostname: str | None = None
    source_ip: str | None = None
    dest_ip: str | None = None
    dest_port: int | None = None
    username: str | None = None
    http_method: str | None = None
    http_path: str | None = None
    http_status: int | None = None
    user_agent: str | None = None
    bytes_in: int | None = None
    bytes_out: int | None = None
    process: str | None = None
    event_code: str | None = None  # 例如 Windows 4625
    attributes: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class ParseError:
    line_number: int
    reason: str


@dataclass(frozen=True, slots=True)
class ParseResult:
    logs: list[NormalizedLog]
    errors: list[ParseError]


def parse(content: bytes, source_type: str, *, tz: tzinfo, now: datetime) -> ParseResult: ...
```

解析規則：

- 型別定義放在 `detection/types.py`，由 `parsers` 匯入。
- 編碼依序嘗試 UTF-8（含 BOM）與 UTF-16（需有 BOM），無效位元組以替代字元取代。移除 NUL 字元，因為 PostgreSQL 的 text 不接受。
- 傳統 syslog 沒有年份與時區：時區由匯入者指定，年份取不晚於 `now` 加一天的最近一年。
- 登入事件的 `action` 一律為 `login`，成敗由 `outcome` 表示。Windows 4624 為成功，4625 為失敗。
- IP 必須通過 `ipaddress` 驗證，無效者為 `None`，原文仍保留在 `raw`。

## 偵測介面

```python
@dataclass(frozen=True, slots=True)
class Reason:
    code: str
    description: str               # 繁體中文，直接顯示給使用者
    observed: float | str
    threshold: float | str | None


@dataclass(frozen=True, slots=True)
class Detection:
    event_type: str
    detector: str
    rule_id: str
    title: str
    risk_score: int                # 0–100
    severity: str                  # 必須由 severity_for(risk_score) 取得
    confidence: float              # 0–1
    source_ip: str | None
    username: str | None
    first_seen: datetime
    last_seen: datetime
    event_count: int
    reasons: list[Reason]
    mitre_technique: str | None
    dedup_key: str
    model_version: str | None
    log_ids: list[UUID]


def detect(
    logs: Sequence[NormalizedLog],
    *,
    since: datetime,               # 只回報觸發時間不早於此的偵測
    config: DetectionConfig,
    model: BaselineModel | None,   # None 時只執行規則
) -> list[Detection]: ...
```

`logs` 包含 `since` 之前的回看資料，不需預先排序。相同輸入必須得到相同輸出。

### 規則與預設門檻

以下數值皆為假設，集中在 `DetectionConfig`，不可散落在程式中。

| 規則 | 類型 | 條件 | 分數 | MITRE |
| --- | --- | --- | --- | --- |
| `AUTH-001` | `brute_force` | 同一 IP 在 5 分鐘內登入失敗至少 5 次 | 60，每多一次加 1，上限 85；10 分鐘內隨後登入成功則為 95 | T1110 |
| `AUTH-002` | `brute_force` | 同一 IP 在 10 分鐘內對至少 5 個帳號登入失敗 | 75 | T1110.003 |
| `AUTH-003` | `anomalous_login` | 帳號至少有 10 次歷史成功登入，且本次來自未見過的網段（IPv4 /24、IPv6 /64）或不尋常時段 | 符合一項 45，兩項 65 | T1078 |
| `WEB-001` | `request_flood` | 同一 IP 在 60 秒內至少 300 個請求 | 55，達門檻兩倍 70，五倍 85 | T1499 |
| `WEB-002` | `suspicious_ip` | 同一 IP 在 5 分鐘內有至少 20 個不同路徑回傳 4xx | 65 | T1595 |
| `AUTH-004` | `brute_force` | 同一帳號在 30 分鐘內從至少 5 個 IP 登入失敗，合計至少 10 次 | 75 | T1110 |
| `WEB-003` | `suspicious_ip` | 請求符合 SQL 注入、路徑穿越、跨站腳本、命令注入、敏感檔案或掃描工具特徵 | 45，至少 3 次或 2 種類型 65；有 2xx 回應再加 10 | T1190 |
| `NET-001` | `traffic_anomaly` | 同一來源每小時 `bytes_out` 超過中位數加 6 倍 MAD，且至少 50 MB | 60 | T1048 |
| `ML-001` | `behavior_anomaly` | Isolation Forest 判定單一 IP 的 5 分鐘特徵視窗異常 | 依模型分數，上限 69 | |

補充說明：

- 同一規則與實體在每個 UTC 小時最多產生一筆偵測，與 `dedup_key` 的粒度一致。攻擊持續時每次匯入都會再次回報，讓次數與分數更新。
- `AUTH-001` 的成功登入可以在後續批次才出現，此時以成功登入作為觸發點，重新回報 95 分。
- `AUTH-003` 的不尋常時段，是指與過往所有登入時段相差超過 2 小時，以 `APP_TIMEZONE` 的當地時間計算。
- `NET-001` 先與該來源先前各小時比較；歷史少於 12 小時時改與所有來源比較，仍不足則不判斷。
- `ML-001` 的視窗至少要有 10 筆日誌，且除了模型分數外，還必須有一項特徵偏離基準 6 倍以上。只看模型分數時，合成的正常流量也會誤報。

需要的回看期間：`AUTH-003` 為 30 天且只需成功登入，`NET-001` 為 7 天，其餘為 1 小時。服務層分別查詢，避免載入 30 天的全部日誌；`NET-001` 的歷史由資料庫加總為每小時一筆。

### 評分

- **分級**：低於 40 為 `low`，40–69 為 `medium`，70–89 為 `high`，90 以上為 `critical`。
- **混合**：規則與模型在同一實體及時間視窗同時命中時，合併為一個 `hybrid` 偵測，分數為 `min(100, 規則分數 + round(15 × 模型分數))`，模型分數介於 0–1。
- **只有模型命中**時上限 69，因為非監督式異常不足以單獨構成高風險。
- **實體風險**（IP 或帳號）：`100 × (1 − Π(1 − sᵢ/100 × 0.5^(hᵢ/24)))`，其中 `sᵢ` 為過去 7 天非誤報事件的分數，`hᵢ` 為距今小時數。查詢時依當下時間重新計算，`GET /risk/entities` 不讀取資料表。

### 模型

- 特徵：請求數、登入失敗率、不同帳號數、不同路徑數、4xx 比例、流出位元組對數、是否為非上班時間。
- 以固定亂數種子訓練。基準視窗少於 200 個時不訓練，系統只執行規則，並由 API 回報此狀態。
- 以 `python -m app.cli train-model` 訓練，使用最近 14 天的日誌，並排除非誤報事件的證據日誌。目前不會自動重新訓練。
- 模型檔附版本與 SHA-256，載入前必須比對。joblib 檔能執行任意程式碼，因此不可接受使用者上傳的模型。

## 報告

- `services/report_queries.py` 查詢，`reports/content.py` 組成快照，`reports/pdf.py` 與 `reports/csv_export.py` 轉換格式。與儀表板相同的數字直接呼叫 `services/dashboard.py`。
- 標記為誤報的事件不列入統計，威脅分析報告會另外列出誤報數。
- IP 風險分數使用 `detection/scoring.py` 的公式，但以報告期間結束時計算，因此過去期間的報告與 `GET /risk/entities` 的目前分數不同。
- 事件清單最多 100 筆、排名最多 50 筆，截斷時報告會註明總數。超過兩天的趨勢以每日合計顯示。
- 後端每 10 分鐘檢查一次，為最近 7 個已結束的當地日補上缺少的每日報告，時間不早於隔天的 `DAILY_REPORT_HOUR` 點。開始收集日誌之前的日子不產生。設定 `DAILY_REPORT_ENABLED=false` 可停用。
- 自動產生的報告不會因為較晚匯入的日誌而更新，需要時請手動重新產生。

## AI 介面

```python
class LLMProvider(ABC):
    name: str
    model: str
    is_mock: bool

    def plan_query(self, question: str, history: list[Turn]) -> QueryPlan: ...
    def answer(self, question: str, history: list[Turn], result: QueryResult) -> str: ...
    def analyze(self, event: EventFacts) -> Analysis: ...
    def analyze_logs(self, logs: list[LogFacts]) -> Analysis: ...


class StructuredLLMProvider(LLMProvider):
    """語言模型的共同基底，子類別只需實作 complete。"""

    def complete(self, *, system: str, user: str, response_model: type[T]) -> T: ...
```

- 供應商由 `LLM_PROVIDER` 選擇：`mock`（預設）、`anthropic`、`openai_compatible`。新增供應商時，在 `ai/factory.py` 註冊。
- 模擬模式直接實作三個方法，依資料與固定規則回答；語言模型則繼承 `StructuredLLMProvider`。
- `openai_compatible` 透過 `LLM_BASE_URL` 支援自架模型。
- `QueryPlan` 只含固定選項與有上限的值，由 `services/ai.py` 轉成參數化查詢，模型不能產生 SQL。
- 供應商是同步介面，服務層以執行緒呼叫，並在等待期間釋放資料庫連線。
- 逾時 30 秒，最多重試 1 次。失敗時回傳 `llm_unavailable`，不可悄悄改用模擬結果。
- 唯一例外是設定 `anthropic` 但沒有金鑰：啟動時記錄警告並使用模擬模式，介面會顯示目前為模擬模式。
