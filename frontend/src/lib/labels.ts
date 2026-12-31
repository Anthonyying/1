import type { AlertStatus, ReportType, Severity } from '../api/types'

export const severityLabel: Record<Severity, string> = {
  critical: '嚴重',
  high: '高',
  medium: '中',
  low: '低',
}
export const severityColor: Record<Severity, string> = {
  critical: '#dc3c3d',
  high: '#f18a59',
  medium: '#fbb315',
  low: '#7d9db5',
}
export const statusLabel: Record<AlertStatus, string> = {
  open: '待處理',
  investigating: '調查中',
  resolved: '已解決',
  closed: '已關閉',
}

const eventTypes: Record<string, string> = {
  brute_force: '暴力破解',
  anomalous_login: '異常登入',
  suspicious_ip: '可疑 IP',
  request_flood: '大量請求',
  traffic_anomaly: '異常流量',
  behavior_anomaly: '異常行為',
}
/** Unknown types are shown as sent, so a new detector is never hidden or mislabelled. */
export const eventTypeLabel = (type: string) => eventTypes[type] ?? type

export const reportTypeLabel: Record<ReportType, string> = {
  daily: '每日安全報告',
  threat: '威脅分析報告',
  abnormal_login: '異常登入報告',
  ip_risk: 'IP 風險分析',
}
const detectors: Record<string, string> = { rule: '規則', ml: '機器學習', hybrid: '規則與機器學習' }
export const detectorLabel = (detector: string) => detectors[detector] ?? detector
