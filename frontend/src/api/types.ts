export const SEVERITIES = ['critical', 'high', 'medium', 'low'] as const
export type Severity = (typeof SEVERITIES)[number]
export const STATUSES = ['open', 'investigating', 'resolved', 'closed'] as const
export type AlertStatus = (typeof STATUSES)[number]

export interface User {
  id: string
  username: string
  display_name: string
  role: 'admin' | 'user'
}
export interface LoginResponse {
  access_token: string
  token_type: string
  expires_in: number
  user: User
}
export interface Page<T> {
  items: T[]
  total: number
  page: number
  page_size: number
}
export interface Reason {
  code: string
  description: string
  observed: number | string
  threshold: number | string | null
}
export interface Person {
  id: string
  display_name: string
}
export interface Alert {
  id: string
  event_id: string
  event_type: string
  title: string
  severity: Severity
  risk_score: number
  source_ip: string | null
  username: string | null
  reasons: Reason[]
  first_seen: string
  last_seen: string
  event_count: number
  status: AlertStatus
  is_false_positive: boolean
  assignee: Person | null
  created_at: string
  updated_at: string
  resolved_at: string | null
}
export interface AlertNote {
  id: string
  kind: 'note' | 'status_change' | 'assignment' | 'false_positive'
  body: string
  old_value: string | null
  new_value: string | null
  author: Person | null
  created_at: string
}
export interface Summary {
  total_events: number
  previous_events: number
  by_severity: Record<Severity, number>
  open_alerts: number
  open_critical_alerts: number
  log_count: number
}
export interface Trend<K extends string> {
  interval: '5m' | '1h' | '1d'
  points: ({ ts: string } & Record<K, number>)[]
}
export interface ThreatType {
  event_type: string
  count: number
}
export interface TimelineItem {
  id: string
  alert_id: string | null
  alert_status: AlertStatus | null
  event_type: string
  title: string
  severity: Severity
  risk_score: number
  source_ip: string | null
  username: string | null
  last_seen: string
}
export interface AiStatus {
  provider: string
  model: string
  is_mock: boolean
}
export interface QueryAnswer extends AiStatus {
  answer: string
  event_ids: string[]
  sources: { event_id: string; alert_id: string | null; title: string; severity: Severity }[]
}
export interface Analysis extends AiStatus {
  summary: string
  explanation: string
  risk_assessment: string
  recommendations: string[]
}
export interface ChatTurn {
  role: 'user' | 'assistant'
  content: string
}
export const REPORT_TYPES = ['daily', 'threat', 'abnormal_login', 'ip_risk'] as const
export type ReportType = (typeof REPORT_TYPES)[number]
export interface ReportSummary {
  id: string
  type: ReportType
  title: string
  period_start: string
  period_end: string
  /** null when the system generated it. */
  created_by: Person | null
  created_at: string
}
export type ReportValueType =
  | 'text'
  | 'number'
  | 'bytes'
  | 'percent'
  | 'time'
  | 'severity'
  | 'event_type'
  | 'detector'
  | 'alert_status'
export type ReportValue = string | number | null
export interface ReportColumn {
  key: string
  label: string
  type: ReportValueType
}
export interface ReportSection {
  title: string
  note: string | null
  /** With a chart, the first column is the time and the others are its series. */
  chart: 'line' | 'stacked' | null
  columns: [ReportColumn, ReportColumn, ...ReportColumn[]]
  rows: Record<string, ReportValue>[]
}
export interface Report extends ReportSummary {
  timezone: string
  summary: string
  warnings: string[]
  metrics: { label: string; value: number; type: ReportValueType }[]
  sections: ReportSection[]
}
export interface LogEntry {
  id: string
  batch_id: string
  occurred_at: string
  ingested_at: string
  source_type: string
  category: string
  action: string
  outcome: string
  hostname: string | null
  source_ip: string | null
  dest_ip: string | null
  dest_port: number | null
  username: string | null
  http_method: string | null
  http_path: string | null
  http_status: number | null
  user_agent: string | null
  bytes_in: number | null
  bytes_out: number | null
  process: string | null
  event_code: string | null
  message: string
  raw: string
  attributes: Record<string, unknown>
}
export interface IngestBatch {
  id: string
  source_type: string
  /** Null for pasted lines. */
  filename: string | null
  status: 'pending' | 'completed' | 'failed'
  accepted_count: number
  rejected_count: number
  error_samples: { line: number; message: string }[]
  created_by: Person | null
  created_at: string
  completed_at: string | null
}
/** What an import or a repeated detection returns. The list leaves `detection` out. */
export interface IngestResult extends IngestBatch {
  /** Null when detection failed. The model version is null when only the rules ran. */
  detection: { event_count: number; new_alert_count: number; model_version: string | null } | null
}
export interface ManagedUser extends User {
  is_active: boolean
  last_login_at: string | null
  created_at: string
}
export interface AuditLog {
  id: string
  actor: { id: string; username: string } | null
  action: string
  target_type: string | null
  target_id: string | null
  outcome: 'success' | 'failure'
  ip_address: string | null
  request_id: string | null
  details: Record<string, unknown>
  created_at: string
}
