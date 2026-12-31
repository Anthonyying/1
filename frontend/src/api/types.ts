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
