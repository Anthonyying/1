import type { ReactNode } from 'react'
import { ApiError } from '../api/client'

const DETAIL_LIMIT = 5
/** Rejected imports name the line instead of a form field. */
const fieldLabel = (field: string) => field.replace(/^line (\d+)$/, '第 $1 行')

export function Loading({ label = '載入中' }: { label?: string }) {
  return (
    <p role="status" className="p-6 text-sm text-muted">
      {label}…
    </p>
  )
}

export function ErrorNote({ error, onRetry }: { error: Error; onRetry?: () => void }) {
  const details = error instanceof ApiError ? error.details : []
  return (
    <div
      role="alert"
      className="flex flex-wrap items-center gap-3 rounded-md border border-critical/60 bg-critical/10 px-4 py-3 text-sm"
    >
      <div className="min-w-0 break-words">
        {error.message}
        {details.length > 0 && (
          <ul className="mt-1 list-disc pl-5">
            {details.slice(0, DETAIL_LIMIT).map((detail, index) => (
              <li key={index}>
                {fieldLabel(detail.field)}：{detail.message}
              </li>
            ))}
          </ul>
        )}
      </div>
      {onRetry && (
        <button type="button" className="btn" onClick={onRetry}>
          重試
        </button>
      )}
    </div>
  )
}

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="px-6 py-12 text-center">
      <p className="font-medium">{title}</p>
      {children && <div className="mt-1 text-sm text-muted">{children}</div>}
    </div>
  )
}
