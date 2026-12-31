import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { useNavigate, useParams } from 'react-router'
import { request } from '../../api/client'
import { SEVERITIES, STATUSES, type Alert, type Page } from '../../api/types'
import { SeverityTag, StatusTag } from '../../components/Severity'
import { Pager, SearchInput, SelectFilter } from '../../components/Filters'
import { Empty, ErrorNote, Loading } from '../../components/States'
import { useAuth } from '../../lib/auth'
import { isIp, PAGE_SIZE, PERIODS, useUrlFilters } from '../../lib/filters'
import { formatTime, hoursAgo } from '../../lib/format'
import { eventTypeLabel, severityLabel, statusLabel } from '../../lib/labels'
import { AlertDetail } from './AlertDetail'
import { useAssignable } from './api'

const SORTS = [
  { value: '-created_at', label: '最新優先' },
  { value: 'created_at', label: '最舊優先' },
  { value: '-risk_score', label: '風險分數高到低' },
  { value: '-updated_at', label: '最近更新' },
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
  const { user } = useAuth()
  const { params, page, filtered, suffix, setPage, setOne, toggle, clear } = useUrlFilters()
  const assignable = useAssignable()

  const q = params.get('q') ?? ''
  const period = params.get('period') ?? ''
  const filters = {
    ...(isIp(q) ? { source_ip: q } : { q }),
    severity: params.getAll('severity'),
    status: params.getAll('status'),
    event_type: params.get('event_type') ?? undefined,
    assignee_id: params.get('assignee_id') ?? undefined,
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
  const open = (id: string) => void navigate(`/alerts/${id}${suffix}`)

  return (
    <div className="space-y-4">
      <h1>警報管理</h1>
      <div className="space-y-3">
        <div className="flex flex-wrap gap-2">
          <SearchInput
            label="搜尋警報"
            placeholder="搜尋標題、帳號或完整 IP"
            className="sm:w-80"
            value={q}
            onApply={(value) => setOne('q', value)}
          />
          <SelectFilter
            label="時間範圍"
            all="所有時間"
            options={PERIODS}
            value={period}
            onChange={(value) => setOne('period', value)}
          />
          <SelectFilter
            label="負責人篩選"
            all="所有負責人"
            options={(assignable.data ?? []).map((person) => ({
              value: person.id,
              label: person.id === user?.id ? `${person.display_name}（我）` : person.display_name,
            }))}
            value={filters.assignee_id ?? ''}
            onChange={(value) => setOne('assignee_id', value)}
          />
          <SelectFilter
            label="誤報"
            all="包含誤報"
            options={[
              { value: 'false', label: '排除誤報' },
              { value: 'true', label: '只看誤報' },
            ]}
            value={params.get('false_positive') ?? ''}
            onChange={(value) => setOne('false_positive', value)}
          />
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
            <button type="button" className="btn" onClick={clear}>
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
                    {!alertId && <th className="hidden px-4 py-2 font-medium xl:table-cell">負責人</th>}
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
                      {!alertId && (
                        <td className="hidden px-4 py-2.5 xl:table-cell">
                          {alert.assignee?.display_name ?? <span className="text-muted">未指派</span>}
                        </td>
                      )}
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
          {alerts.data && (
            <Pager
              total={alerts.data.total}
              unit="個警報"
              page={page}
              onPage={setPage}
              testId="alert-total"
            />
          )}
        </section>
        {alertId && (
          <AlertDetail key={alertId} id={alertId} onClose={() => void navigate(`/alerts${suffix}`)} />
        )}
      </div>
    </div>
  )
}
