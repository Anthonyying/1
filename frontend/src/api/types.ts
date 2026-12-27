export const SEVERITIES = ["critical", "high", "medium", "low"] as const;
export type Severity = (typeof SEVERITIES)[number];
export const STATUSES = ["open", "investigating", "resolved", "closed"] as const;
export type AlertStatus = (typeof STATUSES)[number];

export interface User {
  id: string;
  username: string;
  email: string | null;
  role: string;
  permissions?: string[];
}
export interface LoginResponse {
  access_token: string;
  token_type: string;
  expires_in: number;
  user: User;
}
export interface Page<T> {
  items: T[];
  total: number;
  page: number;
  page_size: number;
}
export interface Alert {
  id: string;
  title: string;
  description: string | null;
  alert_type: string;
  severity: Severity;
  status: AlertStatus;
  risk_score: number;
  source_ip: string | null;
  username: string | null;
  is_false_positive: boolean;
  evidence: unknown;
  created_at: string;
  updated_at: string;
}
export interface Summary {
  hours: number;
  alerts_total: number;
  previous_total: number;
  unresolved_total: number;
  unresolved_critical: number;
  by_severity: Record<Severity, number>;
  logs_total: number;
  generated_at: string;
}
export interface Trend<K extends string> {
  bucket_minutes: number;
  points: ({ time: string } & Record<K, number>)[];
}
export interface ThreatType {
  alert_type: string;
  count: number;
}
export interface TimelineItem {
  alert_id: string;
  title: string;
  alert_type: string;
  severity: Severity;
  status: AlertStatus;
  source_ip: string | null;
  occurred_at: string;
}
export interface Timeline {
  start: string;
  end: string;
  total: number;
  items: TimelineItem[];
}
export interface AiStatus {
  provider: string;
  model: string;
  is_mock: boolean;
}
export interface AiSource {
  alert_id: string;
  title: string;
  severity: Severity;
}
export interface AiAnswer extends AiStatus {
  answer: string;
  sources: AiSource[];
}
export type AiTask = "explain" | "risk" | "remediation" | "summary";
export interface ChatTurn {
  role: "user" | "assistant";
  content: string;
}
