import { useEffect, useState } from 'react'
import { formatNumber } from '../lib/format'
import { PAGE_SIZE } from '../lib/filters'

/** A text filter that applies itself shortly after typing stops. */
export function SearchInput({
  label,
  placeholder,
  value,
  onApply,
  maxLength = 200,
  className = '',
}: {
  label: string
  placeholder: string
  value: string
  onApply: (value: string) => void
  maxLength?: number
  className?: string
}) {
  const [text, setText] = useState(value)
  const [applied, setApplied] = useState(value)
  if (value !== applied) {
    // The address changed from outside the box, for example by clearing the filters.
    setApplied(value)
    if (text.trim() !== value) setText(value)
  }
  useEffect(() => {
    if (text.trim() === value) return
    const timer = setTimeout(() => onApply(text.trim()), 300)
    return () => clearTimeout(timer)
  })
  return (
    <input
      type="search"
      aria-label={label}
      placeholder={placeholder}
      className={`field ${className}`}
      maxLength={maxLength}
      value={text}
      onChange={(event) => setText(event.target.value)}
    />
  )
}

export function SelectFilter({
  label,
  all,
  options,
  value,
  onChange,
}: {
  label: string
  /** Text of the choice that removes the filter. */
  all: string
  options: { value: string; label: string }[]
  value: string
  onChange: (value: string) => void
}) {
  return (
    <select
      aria-label={label}
      className="field w-auto max-w-full"
      value={value}
      onChange={(event) => onChange(event.target.value)}
    >
      <option value="">{all}</option>
      {options.map((option) => (
        <option key={option.value} value={option.value}>
          {option.label}
        </option>
      ))}
    </select>
  )
}

export function Pager({
  total,
  unit,
  page,
  onPage,
  testId,
}: {
  total: number
  unit: string
  page: number
  onPage: (page: number) => void
  testId?: string
}) {
  if (total === 0) return null
  const pages = Math.ceil(total / PAGE_SIZE)
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 border-t border-line px-4 py-2.5 text-sm">
      <span className="text-muted" data-testid={testId}>
        共 {formatNumber(total)} {unit}
      </span>
      <span className="flex items-center gap-2">
        <button type="button" className="btn" disabled={page <= 1} onClick={() => onPage(page - 1)}>
          上一頁
        </button>
        <span className="tabular-nums">
          {page} / {pages}
        </span>
        <button type="button" className="btn" disabled={page >= pages} onClick={() => onPage(page + 1)}>
          下一頁
        </button>
      </span>
    </div>
  )
}
