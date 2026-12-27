import type { AlertStatus, User } from '../api/types'

const next: Record<AlertStatus, AlertStatus[]> = {
  open: ['investigating', 'resolved'],
  investigating: ['open', 'resolved'],
  resolved: ['investigating', 'closed'],
  closed: ['investigating'],
}

/** Statuses the server accepts next. Mirrors docs/api.md; the server still decides. */
export function nextStatuses(status: AlertStatus, role: User['role']): AlertStatus[] {
  return status === 'closed' && role !== 'admin' ? [] : next[status]
}
