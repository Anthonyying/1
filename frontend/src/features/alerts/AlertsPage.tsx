import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { useEffect, useState } from 'react'
import { useNavigate, useParams, useSearchParams } from 'react-router'
import { request } from '../../api/client'
import { SEVERITIES, STATUSES, type Alert, type Page } from '../../api/types'
import { SeverityTag, StatusTag } from '../../components/Severity'
import { Empty, ErrorNote, Loading } from '../../components/States'
import { formatNumber, formatTime, hoursAgo } from '../../lib/format'
import { eventTypeLabel, severityLabel, statusLabel } from '../../lib/labels'
import { AlertDetail } from './AlertDetail'

/** The API matches text against titles and accounts, and addresses exactly. */
const isIp = (text: string) => /^(\d{1,3}(\.\d{1,3}){3}|[\da-f]*:[\da-f:.]+)$/i.test(text)

const PAGE_SIZE = 20
const SORTS = [
  { value: '-created_at', label: '最新優先' },
  { value: 'created_at', label: '最舊優先' },
  { value: '-risk_score', label: '風險分數高到低' },
  { value: '-updated_at', label: '最近更新' },
]
const PERIODS = [
  { value: '1', label: '過去 1 小時' },
  { value: '24', label: '過去 24 小時' },
  { value: '168', label: '過去 7 天' },
  { value: '720', label: '過去 30 天' },
]

function Toggles<T extends string>({
  name,
  legend,
  options,
  labels,
  selected,
  onToggle,
}: {
  name: string
  legend: string
  options: readonly T[]
  labels: Record<T, string>
  selected: string[]
  onToggle: (name: string, value: T) => void
}) {
  return (
    <fieldset className="flex flex-wrap items-center gap-1.5">
      <legend className="float-left mr-2 text-sm text-muted">{legend}</legend>
      {options.map((option) => (
        <button
          key={option}
          type="button"
          aria-pressed={selected.includes(option)}
          onClick={() => onToggle(name, option)}
          className={`rounded border px-2.5 py-1 text-sm ${selected.includes(option) ? 'border-accent bg-accent/20 text-ink' : 'border-line text-muted hover:text-ink'}`}
        >
          {labels[option]}
        </button>
      ))}
    </fieldset>
  )
}

export function AlertsPage() {
  const { alertId } = useParams()
  const navigate = useNavigate()
  const [params, setParams] = useSearchParams()
  const [search, setSearch] = useState(params.get('q') ?? '')

  const change = (edit: (next: URLSearchParams) => void) =>
    setParams(
      (current) => {
        const next = new URLSearchParams(current)
        next.delete('page')
        edit(next)
        return next
      },
      { replace: true },
    )
  const setOne = (name: string, value: string) =>
    change((next) => (value ? next.set(name, value) : next.delete(name)))
  const toggle = (name: string, value: string) =>
    change((next) => {
      const values = next.getAll(name)
      next.delete(name)
      for (const item of values.includes(value) ? values.filter((v) => v !== value) : [...values, value])
        next.append(name, item)
    })

  const q = params.get('q') ?? ''
  const [appliedQ, setAppliedQ] = useState(q)
  if (q !== appliedQ) {
    // The address changed from outside the box, for example by clearing the filters.
    setAppliedQ(q)
    if (search.trim() !== q) setSearch(q)
  }
  useEffect(() => {
    if (search.trim() === q) return
    const timer = setTimeout(() => setOne('q', search.trim()), 300)
    return () => clearTimeout(timer)
  })

  const page = Math.max(1, Number(params.get('page')) || 1)
  const period = params.get('period') ?? ''
  const filters = {
    ...(isIp(q) ? { source_ip: q } : { q }),
    severity: params.getAll('severity'),
    status: params.getAll('status'),
    event_type: params.get('event_type') ?? undefined,
    is_false_positive: params.get('false_positive') ?? undefined,
    sort: params.get('sort') ?? '-created_at',
    page,
    page_size: PAGE_SIZE,
  }
  const alerts = useQuery({
    queryKey: ['alerts', 'list', filters, period],
    queryFn: () =>
      request<Page<Alert>>('/alerts', {
        query: { ...filters, from: period ? hoursAgo(Number(period)) : undefined },
      }),
    placeholderData: keepPreviousData,
  })
  const filtered = [...params.keys()].some((key) => key !== 'sort' && key !== 'page')
  const suffix = params.size ? `?${params}` : ''
  const open = (id: string) => void navigate(`/alerts/${id}${suffix}`)
  const pages = Math.max(1, Math.ceil((alerts.data?.total ?? 0) / PAGE_SIZE))

  return (
    <div className="space-y-4">
      <h1>警報管理</h1>
      <div className="space-y-3">
        <div className="flex flex-wrap gap-2">
          <input
            type="search"
            aria-label="搜尋警報"
            placeholder="搜尋標題、帳號或完整 IP"
            className="field sm:w-80"
            value={search}
            onChange={(event) => setSearch(event.target.value)}
          />
          <select
            aria-label="時間範圍"
            className="field w-auto"
            value={period}
            onChange={(event) => setOne('period', event.target.value)}
          >
            <option value="">所有時間</option>
            {PERIODS.map((item) => (
              <option key={item.value} value={item.value}>
                {item.label}
              </option>
            ))}
          </select>
          <select
            aria-label="誤報"
            className="field w-auto"
            value={params.get('false_positive') ?? ''}
            onChange={(event) => setOne('false_positive', event.target.value)}
          >
            <option value="">包含誤報</option>
            <option value="false">排除誤報</option>
            <option value="true">只看誤報</option>
          </select>
          <select
            aria-label="排序"
            className="field w-auto"
            value={filters.sort}
            onChange={(event) => setOne('sort', event.target.value)}
          >
            {SORTS.map((item) => (
              <option key={item.value} value={item.value}>
                {item.label}
              </option>
            ))}
          </select>
          {filtered && (
            <button
              type="button"
              className="btn"
              onClick={() => {
                setSearch('')
                setParams({}, { replace: true })
              }}
            >
              清除篩選
            </button>
          )}
        </div>
        <div className="flex flex-wrap gap-x-8 gap-y-2">
          <Toggles
            name="severity"
            legend="等級"
            options={SEVERITIES}
            labels={severityLabel}
            selected={filters.severity}
            onToggle={toggle}
          />
          <Toggles
            name="status"
            legend="狀態"
            options={STATUSES}
            labels={statusLabel}
            selected={filters.status}
            onToggle={toggle}
          />
          {filters.event_type && (
            <button
              type="button"
              className="rounded border border-accent bg-accent/20 px-2.5 py-1 text-sm"
              onClick={() => setOne('event_type', '')}
            >
              類型：{eventTypeLabel(filters.event_type)}，點選移除
            </button>
          )}
        </div>
      </div>

      <div
        className={`grid items-start gap-4 ${alertId ? 'lg:grid-cols-[minmax(0,1fr)_minmax(24rem,30rem)]' : ''}`}
      >
        <section
          aria-label="警報列表"
          className={`min-w-0 rounded-lg border border-line bg-panel ${alertId ? 'hidden lg:block' : ''}`}
        >
          {alerts.error && (
            <div className="p-4">
              <ErrorNote error={alerts.error} onRetry={() => void alerts.refetch()} />
            </div>
          )}
          {alerts.isPending && <Loading label="正在載入警報" />}
          {alerts.data?.items.length === 0 && (
            <Empty title={filtered ? '沒有符合條件的警報' : '目前沒有警報'}>
              {filtered ? '試著減少篩選條件。' : '偵測到威脅時，警報會自動出現在這裡。'}
            </Empty>
          )}
          {alerts.data && alerts.data.items.length > 0 && (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-line text-muted">
                  <tr>
                    <th className="px-4 py-2 font-medium">等級</th>
                    <th className="px-4 py-2 font-medium">警報</th>
                    <th className="hidden px-4 py-2 font-medium md:table-cell">來源 IP</th>
                    <th className="px-4 py-2 font-medium">狀態</th>
                    <th className="hidden px-4 py-2 text-right font-medium sm:table-cell">風險</th>
                    <th className="hidden px-4 py-2 font-medium md:table-cell">時間</th>
                  </tr>
                </thead>
                <tbody>
                  {alerts.data.items.map((alert) => (
                    <tr
                      key={alert.id}
                      onClick={() => open(alert.id)}
                      data-testid="alert-row"
                      className={`cursor-pointer border-b border-line last:border-0 hover:bg-raised ${alert.id === alertId ? 'bg-raised' : ''}`}
                    >
                      <td className="px-4 py-2.5">
                        <SeverityTag severity={alert.severity} />
                      </td>
                      <td className="px-4 py-2.5">
                        <button
                          type="button"
                          className="text-left break-words"
                          onClick={(event) => {
                            event.stopPropagation()
                            open(alert.id)
                          }}
                        >
                          {alert.title}
                        </button>
                        <span className="block text-[13px] text-muted">
                          {eventTypeLabel(alert.event_type)}
                          {alert.is_false_positive && '，已標記誤報'}
                        </span>
                      </td>
                      <td className="hidden px-4 py-2.5 tabular-nums md:table-cell">
                        {alert.source_ip ?? '無'}
                      </td>
                      <td className="px-4 py-2.5">
                        <StatusTag status={alert.status} />
                      </td>
                      <td className="hidden px-4 py-2.5 text-right tabular-nums sm:table-cell">
                        {alert.risk_score}
                      </td>
                      <td className="hidden px-4 py-2.5 whitespace-nowrap tabular-nums md:table-cell">
                        {formatTime(alert.created_at)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {alerts.data && alerts.data.total > 0 && (
            <div className="flex flex-wrap items-center justify-between gap-3 border-t border-line px-4 py-2.5 text-sm">
              <span className="text-muted" data-testid="alert-total">
                共 {formatNumber(alerts.data.total)} 個警報
              </span>
              <span className="flex items-center gap-2">
                <button
                  type="button"
                  className="btn"
                  disabled={page <= 1}
                  onClick={() => change((next) => next.set('page', String(page - 1)))}
                >
                  上一頁
                </button>
                <span className="tabular-nums">
                  {page} / {pages}
                </span>
                <button
                  type="button"
                  className="btn"
                  disabled={page >= pages}
                  onClick={() => change((next) => next.set('page', String(page + 1)))}
                >
                  下一頁
                </button>
              </span>
            </div>
          )}
        </section>
        {alertId && (
          <AlertDetail key={alertId} id={alertId} onClose={() => void navigate(`/alerts${suffix}`)} />
        )}
      </div>
    </div>
  )
}
