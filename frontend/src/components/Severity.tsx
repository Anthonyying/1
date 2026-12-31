import type { AlertStatus, Severity } from '../api/types'
import { severityColor, severityLabel, statusLabel } from '../lib/labels'

const filled: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1 }

/** Bars give the level a shape as well as a colour. */
export function SeverityBars({ severity }: { severity: Severity }) {
  return (
    <svg width="16" height="14" viewBox="0 0 16 14" aria-hidden="true" className="shrink-0">
      {[1, 2, 3, 4].map((level) => (
        <rect
          key={level}
          x={(level - 1) * 4}
          y={13 - level * 3}
          width="3"
          height={level * 3}
          rx="0.5"
          fill={level <= filled[severity] ? severityColor[severity] : '#3a4d5c'}
        />
      ))}
    </svg>
  )
}

export function SeverityTag({ severity }: { severity: Severity }) {
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
      <SeverityBars severity={severity} />
      {severityLabel[severity]}
    </span>
  )
}

const statusStyle: Record<AlertStatus, string> = {
  open: 'border-high/70 text-high',
  investigating: 'border-accent/80 text-[#84b9f3]',
  resolved: 'border-good/70 text-[#5fd072]',
  closed: 'border-line text-muted',
}

export function StatusTag({ status }: { status: AlertStatus }) {
  return (
    <span
      className={`inline-block rounded border px-1.5 text-[13px] whitespace-nowrap ${statusStyle[status]}`}
    >
      {statusLabel[status]}
    </span>
  )
}
