import type { AlertStatus, ReportType, Severity, User } from '../api/types'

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

export const sourceTypes: Record<string, string> = {
  linux_syslog: 'Linux 系統',
  ssh: 'SSH',
  web: '網站伺服器',
  windows: 'Windows 安全事件',
  generic: 'CSV 或 JSON',
}
export const logCategories: Record<string, string> = {
  auth: '身分驗證',
  web: '網站',
  system: '系統',
  network: '網路',
  process: '程序',
  other: '其他',
}
export const outcomes: Record<string, string> = { success: '成功', failure: '失敗', unknown: '未知' }
export const roleLabel: Record<User['role'], string> = { admin: '管理員', user: '一般使用者' }
export const auditActions: Record<string, string> = {
  'auth.login': '登入',
  'auth.logout': '登出',
  'auth.change_password': '變更密碼',
  'user.create': '建立使用者',
  'user.update': '修改使用者',
  'log.import': '匯入日誌',
  'log.detect': '重新執行偵測',
  'alert.update': '更新警報',
  'alert.false_positive': '變更誤報標記',
  'alert.note': '新增處理紀錄',
  'report.create': '產生報告',
  'report.download': '下載報告',
}
export const toOptions = (labels: Record<string, string>) =>
  Object.entries(labels).map(([value, label]) => ({ value, label }))
