import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { useNavigate, useParams } from 'react-router'
import { request } from '../../api/client'
import type { LogEntry, Page } from '../../api/types'
import { Pager, SearchInput, SelectFilter } from '../../components/Filters'
import { Empty, ErrorNote, Loading } from '../../components/States'
import { isIp, PAGE_SIZE, PERIODS, useUrlFilters } from '../../lib/filters'
import { formatExact, hoursAgo } from '../../lib/format'
import { logCategories, outcomes, sourceTypes, toOptions } from '../../lib/labels'
import { AnalysisResult } from '../assistant/Answer'
import { useAiStatus, useLogAnalysis } from '../assistant/api'
import { LogDetail } from './LogDetail'
import { LogsTabs } from './LogsTabs'

/** The API analyses at most this many entries at once. */
const SELECTION_LIMIT = 50

function SelectionBar({ ids, onClear }: { ids: string[]; onClear: () => void }) {
  const ai = useAiStatus()
  const analysis = useLogAnalysis()
  const [analysed, setAnalysed] = useState<string[]>([])
  const outdated = analysed.length !== ids.length || analysed.some((id) => !ids.includes(id))
  return (
    <section
      aria-label="分析選取的日誌"
      className="space-y-4 rounded-lg border border-line bg-panel p-4 text-sm"
    >
      <div className="flex flex-wrap items-center gap-3">
        <span data-testid="selection-count">
          已選取 {ids.length} 筆日誌，最多 {SELECTION_LIMIT} 筆
        </span>
        <button
          type="button"
          className="btn btn-primary"
          disabled={analysis.isPending}
          onClick={() => {
            setAnalysed(ids)
            analysis.mutate(ids)
          }}
        >
          用 AI 分析
        </button>
        <button type="button" className="btn" onClick={onClear}>
          取消選取
        </button>
        {ai.data && !ai.data.is_mock && (
          <span className="text-muted">日誌內容會傳送給 {ai.data.model}，常見格式的密碼會先遮蔽。</span>
        )}
      </div>
      {analysis.isPending && <Loading label="分析中" />}
      {analysis.error && <ErrorNote error={analysis.error} />}
      {analysis.data && !analysis.isPending && (
        <div className="max-w-3xl">
          {outdated && <p className="mb-3 text-medium">選取的日誌已變更，以下是先前的分析結果。</p>}
          <AnalysisResult analysis={analysis.data} />
        </div>
      )}
    </section>
  )
}

export function LogsPage() {
  const { logId } = useParams()
  const navigate = useNavigate()
  const { params, page, filtered, suffix, setPage, setOne, clear } = useUrlFilters()
  const [selected, setSelected] = useState<string[]>([])

  const q = params.get('q') ?? ''
  const period = params.get('period') ?? ''
  const filters = {
    ...(isIp(q) ? { source_ip: q } : { q }),
    username: params.get('username') ?? undefined,
    source_type: params.get('source_type') ?? undefined,
    category: params.get('category') ?? undefined,
    outcome: params.get('outcome') ?? undefined,
    page,
    page_size: PAGE_SIZE,
  }
  const logs = useQuery({
    queryKey: ['logs', 'list', filters, period],
    queryFn: () =>
      request<Page<LogEntry>>('/logs', {
        query: { ...filters, from: period ? hoursAgo(Number(period)) : undefined },
      }),
    placeholderData: keepPreviousData,
  })
  const open = (id: string) => void navigate(`/logs/${id}${suffix}`)
  const items = logs.data?.items ?? []
  const wholePage = items.length > 0 && items.every((log) => selected.includes(log.id))
  const full = selected.length >= SELECTION_LIMIT
  const toggle = (id: string) =>
    setSelected((current) =>
      current.includes(id) ? current.filter((other) => other !== id) : [...current, id],
    )
  const togglePage = () =>
    setSelected((current) => {
      const ids = items.map((log) => log.id)
      if (wholePage) return current.filter((id) => !ids.includes(id))
      return [...new Set([...current, ...ids])].slice(0, SELECTION_LIMIT)
    })

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-x-6 gap-y-2">
        <h1>日誌</h1>
        <LogsTabs />
      </div>
      <div className="flex flex-wrap gap-2">
        <SearchInput
          label="搜尋日誌"
          placeholder="搜尋內容、主機或完整 IP"
          className="sm:w-72"
          value={q}
          onApply={(value) => setOne('q', value)}
        />
        <SearchInput
          label="帳號"
          placeholder="完整帳號"
          className="sm:w-40"
          maxLength={255}
          value={filters.username ?? ''}
          onApply={(value) => setOne('username', value)}
        />
        <SelectFilter
          label="時間範圍"
          all="所有時間"
          options={PERIODS}
          value={period}
          onChange={(value) => setOne('period', value)}
        />
        <SelectFilter
          label="來源類型"
          all="所有來源類型"
          options={toOptions(sourceTypes)}
          value={filters.source_type ?? ''}
          onChange={(value) => setOne('source_type', value)}
        />
        <SelectFilter
          label="類別"
          all="所有類別"
          options={toOptions(logCategories)}
          value={filters.category ?? ''}
          onChange={(value) => setOne('category', value)}
        />
        <SelectFilter
          label="結果"
          all="所有結果"
          options={toOptions(outcomes)}
          value={filters.outcome ?? ''}
          onChange={(value) => setOne('outcome', value)}
        />
        {filtered && (
          <button type="button" className="btn" onClick={clear}>
            清除篩選
          </button>
        )}
      </div>

      {selected.length > 0 && <SelectionBar ids={selected} onClear={() => setSelected([])} />}

      <div
        className={`grid items-start gap-4 ${logId ? 'lg:grid-cols-[minmax(0,1fr)_minmax(24rem,30rem)]' : ''}`}
      >
        <section
          aria-label="日誌列表"
          className={`min-w-0 rounded-lg border border-line bg-panel ${logId ? 'hidden lg:block' : ''}`}
        >
          {logs.error && (
            <div className="p-4">
              <ErrorNote error={logs.error} onRetry={() => void logs.refetch()} />
            </div>
          )}
          {logs.isPending && <Loading label="正在載入日誌" />}
          {logs.data && items.length === 0 && (
            <Empty title={filtered ? '沒有符合條件的日誌' : '還沒有日誌'}>
              {filtered ? '試著減少篩選條件。' : '管理員匯入日誌後，就能在這裡搜尋。'}
            </Empty>
          )}
          {items.length > 0 && (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-line text-muted">
                  <tr>
                    <th className="py-2 pl-4">
                      <input
                        type="checkbox"
                        aria-label="選取這一頁"
                        checked={wholePage}
                        disabled={full && !wholePage}
                        onChange={togglePage}
                      />
                    </th>
                    <th className="px-4 py-2 font-medium">時間</th>
                    <th className="px-4 py-2 font-medium">內容</th>
                    <th className="hidden px-4 py-2 font-medium md:table-cell">來源 IP</th>
                    <th className="hidden px-4 py-2 font-medium md:table-cell">帳號</th>
                    <th className="hidden px-4 py-2 font-medium sm:table-cell">結果</th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((log) => (
                    <tr
                      key={log.id}
                      data-testid="log-row"
                      onClick={() => open(log.id)}
                      className={`cursor-pointer border-b border-line last:border-0 hover:bg-raised ${log.id === logId ? 'bg-raised' : ''}`}
                    >
                      <td className="py-2.5 pl-4" onClick={(event) => event.stopPropagation()}>
                        <input
                          type="checkbox"
                          aria-label={`選取日誌：${log.message.slice(0, 80)}`}
                          checked={selected.includes(log.id)}
                          disabled={full && !selected.includes(log.id)}
                          onChange={() => toggle(log.id)}
                        />
                      </td>
                      <td className="px-4 py-2.5 tabular-nums sm:whitespace-nowrap">
                        {formatExact(log.occurred_at)}
                      </td>
                      <td className="px-4 py-2.5">
                        <button
                          type="button"
                          className="line-clamp-2 text-left break-all"
                          onClick={(event) => {
                            event.stopPropagation()
                            open(log.id)
                          }}
                        >
                          {log.message}
                        </button>
                        <span className="block text-[13px] text-muted">
                          {sourceTypes[log.source_type] ?? log.source_type}，
                          {logCategories[log.category] ?? log.category}
                        </span>
                      </td>
                      <td className="hidden px-4 py-2.5 tabular-nums md:table-cell">
                        {log.source_ip ?? '無'}
                      </td>
                      <td className="hidden px-4 py-2.5 break-all md:table-cell">{log.username ?? '無'}</td>
                      <td
                        className={`hidden px-4 py-2.5 whitespace-nowrap sm:table-cell ${log.outcome === 'failure' ? 'text-high' : ''}`}
                      >
                        {outcomes[log.outcome] ?? log.outcome}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {logs.data && (
            <Pager total={logs.data.total} unit="筆日誌" page={page} onPage={setPage} testId="log-total" />
          )}
        </section>
        {logId && (
          <LogDetail
            key={logId}
            id={logId}
            onClose={() => void navigate(`/logs${suffix}`)}
            onFilter={(name, value) => void navigate(`/logs?${new URLSearchParams({ [name]: value })}`)}
          />
        )}
      </div>
    </div>
  )
}
