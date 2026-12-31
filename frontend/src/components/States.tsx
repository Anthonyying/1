import type { ReactNode } from 'react'

export function Loading({ label = '載入中' }: { label?: string }) {
  return (
    <p role="status" className="p-6 text-sm text-muted">
      {label}…
    </p>
  )
}

export function ErrorNote({ error, onRetry }: { error: Error; onRetry?: () => void }) {
  return (
    <div
      role="alert"
      className="flex flex-wrap items-center gap-3 rounded-md border border-critical/60 bg-critical/10 px-4 py-3 text-sm"
    >
      <span>{error.message}</span>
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
