import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router'
import { request } from '../../api/client'
import { REPORT_TYPES, type Page, type Report, type ReportSummary, type ReportType } from '../../api/types'
import { Empty, ErrorNote, Loading } from '../../components/States'
import { formatNumber, formatTime } from '../../lib/format'
import { reportTypeLabel } from '../../lib/labels'
import { addDays, periodError, toDay, toPeriod } from './period'

const PAGE_SIZE = 20
const DESCRIPTIONS: Record<ReportType, string> = {
  daily: '一天的事件、警報、登入與流量總覽',
  threat: '威脅類型、偵測規則、處置建議與事件清單',
  abnormal_login: '登入失敗、異常登入與暴力破解',
  ip_risk: '來源 IP 的風險分數與相關事件',
}
const PRESETS = [
  { days: 1, label: '昨天' },
  { days: 7, label: '過去 7 天' },
  { days: 30, label: '過去 30 天' },
]

function CreateReport() {
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const today = toDay(new Date())
  const yesterday = addDays(today, -1)
  const [type, setType] = useState<ReportType>('daily')
  const [first, setFirst] = useState(yesterday)
  const [last, setLast] = useState(yesterday)
  const single = type === 'daily'
  const start = single ? last : first
  const problem = periodError(start, last, today)

  const create = useMutation({
    mutationFn: () =>
      request<Report>('/reports', {
        method: 'POST',
        body: {
          type,
          ...toPeriod(start, last),
          timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
        },
      }),
    onSuccess: (report) => {
      queryClient.setQueryData(['reports', 'detail', report.id], report)
      void queryClient.invalidateQueries({ queryKey: ['reports', 'list'] })
      void navigate(`/reports/${report.id}`)
    },
  })
  const submit = (event: FormEvent) => {
    event.preventDefault()
    if (!problem) create.mutate()
  }

  return (
    <form onSubmit={submit} className="space-y-4 rounded-lg border border-line bg-panel p-4">
      <fieldset>
        <legend className="text-base font-semibold">產生報告</legend>
        <div className="mt-3 grid gap-2 sm:grid-cols-2 xl:grid-cols-4">
          {REPORT_TYPES.map((value) => (
            <label
              key={value}
              className="flex cursor-pointer items-start gap-2.5 rounded-md border border-line p-3 text-sm has-checked:border-accent has-checked:bg-accent/15"
            >
              <input
                type="radio"
                name="type"
                className="mt-1 accent-accent"
                checked={type === value}
                onChange={() => setType(value)}
              />
              <span>
                <span className="block font-medium">{reportTypeLabel[value]}</span>
                <span className="block text-[13px] text-muted">{DESCRIPTIONS[value]}</span>
              </span>
            </label>
          ))}
        </div>
      </fieldset>
      <div className="flex flex-wrap items-end gap-3">
        {!single && (
          <label className="text-sm text-muted">
            開始日期
            <input
              type="date"
              className="field mt-1 block w-auto"
              value={first}
              max={today}
              onChange={(event) => setFirst(event.target.value)}
            />
          </label>
        )}
        <label className="text-sm text-muted">
          {single ? '日期' : '結束日期'}
          <input
            type="date"
            className="field mt-1 block w-auto"
            value={last}
            max={today}
            onChange={(event) => setLast(event.target.value)}
          />
        </label>
        {!single && (
          <div role="group" aria-label="常用期間" className="flex gap-1.5">
            {PRESETS.map((preset) => (
              <button
                key={preset.days}
                type="button"
                className="btn"
                onClick={() => {
                  setFirst(addDays(today, -preset.days))
                  setLast(yesterday)
                }}
              >
                {preset.label}
              </button>
            ))}
          </div>
        )}
        <button
          type="submit"
          className="btn btn-primary sm:ml-auto"
          disabled={problem !== null || create.isPending}
        >
          {create.isPending ? '正在產生…' : '產生報告'}
        </button>
      </div>
      {problem ? (
        <p role="status" className="text-sm text-medium">
          {problem}
        </p>
      ) : (
        last === today && <p className="text-sm text-muted">今天還沒結束，報告只包含到目前為止的資料。</p>
      )}
      {create.error && <ErrorNote error={create.error} />}
    </form>
  )
}

export function ReportsPage() {
  const [params, setParams] = useSearchParams()
  const type = params.get('type') ?? ''
  const page = Math.max(1, Number(params.get('page')) || 1)
  const reports = useQuery({
    queryKey: ['reports', 'list', type, page],
    queryFn: () =>
      request<Page<ReportSummary>>('/reports', { query: { type, page, page_size: PAGE_SIZE } }),
    placeholderData: keepPreviousData,
  })
  const pages = Math.max(1, Math.ceil((reports.data?.total ?? 0) / PAGE_SIZE))
  const show = (nextType: string, nextPage: number) =>
    setParams(
      { ...(nextType && { type: nextType }), ...(nextPage > 1 && { page: String(nextPage) }) },
      { replace: true },
    )

  return (
    <div className="space-y-4">
      <h1>報告中心</h1>
      <CreateReport />
      <section aria-label="報告列表" className="rounded-lg border border-line bg-panel">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line px-4 py-3">
          <div>
            <h2>已產生的報告</h2>
            <p className="text-[13px] text-muted">每日安全報告會在隔天自動產生。</p>
          </div>
          <select
            aria-label="報告類型"
            className="field w-auto"
            value={type}
            onChange={(event) => show(event.target.value, 1)}
          >
            <option value="">所有類型</option>
            {REPORT_TYPES.map((value) => (
              <option key={value} value={value}>
                {reportTypeLabel[value]}
              </option>
            ))}
          </select>
        </div>
        {reports.error && (
          <div className="p-4">
            <ErrorNote error={reports.error} onRetry={() => void reports.refetch()} />
          </div>
        )}
        {reports.isPending && <Loading label="正在載入報告" />}
        {reports.data?.items.length === 0 && (
          <Empty title={type ? '沒有這個類型的報告' : '還沒有報告'}>在上方選擇類型與日期，即可產生。</Empty>
        )}
        {reports.data && reports.data.items.length > 0 && (
          <>
            <table className="w-full text-left text-sm">
              <thead className="border-b border-line text-muted">
                <tr>
                  <th className="px-4 py-2 font-medium">報告</th>
                  <th className="hidden px-4 py-2 font-medium sm:table-cell">產生者</th>
                  <th className="px-4 py-2 font-medium">產生時間</th>
                </tr>
              </thead>
              <tbody>
                {reports.data.items.map((report) => (
                  <tr
                    key={report.id}
                    data-testid="report-row"
                    className="border-b border-line last:border-0 hover:bg-raised"
                  >
                    <td className="px-4 py-2.5">
                      <Link to={`/reports/${report.id}`} className="font-medium hover:underline">
                        {report.title}
                      </Link>
                    </td>
                    <td className="hidden px-4 py-2.5 sm:table-cell">
                      {report.created_by?.display_name ?? '系統自動產生'}
                    </td>
                    <td className="px-4 py-2.5 whitespace-nowrap tabular-nums">
                      {formatTime(report.created_at)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            <div className="flex flex-wrap items-center justify-between gap-3 border-t border-line px-4 py-2.5 text-sm">
              <span className="text-muted">共 {formatNumber(reports.data.total)} 份報告</span>
              <span className="flex items-center gap-2">
                <button
                  type="button"
                  className="btn"
                  disabled={page <= 1}
                  onClick={() => show(type, page - 1)}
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
                  onClick={() => show(type, page + 1)}
                >
                  下一頁
                </button>
              </span>
            </div>
          </>
        )}
      </section>
    </div>
  )
}
