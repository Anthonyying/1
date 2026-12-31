import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useRef, useState, type FormEvent } from 'react'
import { Link } from 'react-router'
import { request } from '../../api/client'
import type { IngestBatch, IngestResult, Page } from '../../api/types'
import { Pager } from '../../components/Filters'
import { Empty, ErrorNote, Loading } from '../../components/States'
import { useAuth } from '../../lib/auth'
import { PAGE_SIZE, useUrlFilters } from '../../lib/filters'
import { formatExact, formatNumber } from '../../lib/format'
import { sourceTypes, toOptions } from '../../lib/labels'
import { LogsTabs } from './LogsTabs'
import { MAX_FILE_BYTES, MAX_LINES, toLines } from './lines'

const batchStatus: Record<IngestBatch['status'], string> = {
  pending: '等待偵測',
  completed: '完成',
  failed: '偵測失敗',
}
const ownZone = Intl.DateTimeFormat().resolvedOptions().timeZone
const zones = [...new Set([ownZone, 'UTC', ...Intl.supportedValuesOf('timeZone')])]

/** Imports change what every other page shows. */
function useRefresh() {
  const queryClient = useQueryClient()
  return () => {
    for (const key of ['ingest', 'logs', 'alerts', 'dashboard'])
      void queryClient.invalidateQueries({ queryKey: [key] })
  }
}

function Rejected({ batch }: { batch: IngestBatch }) {
  if (batch.rejected_count === 0) return null
  return (
    <details>
      <summary className="text-medium">{formatNumber(batch.rejected_count)} 筆無法解析</summary>
      <ul className="mt-1 list-disc space-y-1 pl-5 text-muted">
        {batch.error_samples.map((sample, index) => (
          <li key={index} className="break-words">
            第 {sample.line} 行：{sample.message}
          </li>
        ))}
      </ul>
    </details>
  )
}

function Result({ result }: { result: IngestResult }) {
  return (
    <div
      role="status"
      data-testid="import-result"
      className="space-y-2 rounded-md border border-line bg-raised p-4 text-sm"
    >
      <p>已寫入 {formatNumber(result.accepted_count)} 筆日誌。</p>
      {result.detection ? (
        <>
          <p>
            偵測到 {formatNumber(result.detection.event_count)} 個安全事件，新增{' '}
            {formatNumber(result.detection.new_alert_count)} 個警報。
          </p>
          {result.detection.model_version === null && (
            <p className="text-muted">目前沒有行為模型，這次只使用規則偵測。</p>
          )}
        </>
      ) : (
        <p className="text-medium">日誌已保存，但偵測沒有完成。可以在下方的匯入紀錄重新執行。</p>
      )}
      <Rejected batch={result} />
      <p className="flex gap-4">
        <Link to="/logs" className="underline">
          查看日誌
        </Link>
        <Link to="/alerts" className="underline">
          查看警報
        </Link>
      </p>
    </div>
  )
}

function ImportForm() {
  const refresh = useRefresh()
  const [mode, setMode] = useState<'file' | 'text'>('file')
  const [file, setFile] = useState<File | null>(null)
  const [text, setText] = useState('')
  const [sourceType, setSourceType] = useState('')
  const [timezone, setTimezone] = useState(ownZone)
  const picker = useRef<HTMLInputElement>(null)
  const upload = useMutation({
    mutationFn: () => {
      const options = { source_type: sourceType, timezone }
      if (mode === 'text')
        return request<IngestResult>('/ingest/logs', {
          method: 'POST',
          body: { ...options, lines: toLines(text) },
        })
      const form = new FormData()
      form.append('source_type', sourceType)
      form.append('timezone', timezone)
      form.append('file', file!)
      return request<IngestResult>('/ingest/files', { method: 'POST', body: form })
    },
    onSuccess: () => {
      setFile(null)
      setText('')
      if (picker.current) picker.current.value = ''
      refresh()
    },
  })
  const lines = mode === 'text' ? toLines(text).length : 0
  const problem =
    mode === 'file' && file && file.size > MAX_FILE_BYTES
      ? '檔案超過 10 MB，請分成較小的檔案。'
      : lines > MAX_LINES
        ? `貼上的內容有 ${formatNumber(lines)} 行，最多 ${formatNumber(MAX_LINES)} 行。請改用檔案匯入。`
        : null
  const ready = sourceType && !problem && (mode === 'file' ? file : lines > 0)
  const submit = (event: FormEvent) => {
    event.preventDefault()
    if (ready) upload.mutate()
  }
  return (
    <form onSubmit={submit} className="max-w-2xl space-y-4">
      <fieldset className="flex flex-wrap gap-x-6 gap-y-1 text-sm">
        <legend className="sr-only">匯入方式</legend>
        <label className="flex items-center gap-2">
          <input type="radio" name="mode" checked={mode === 'file'} onChange={() => setMode('file')} />
          上傳檔案
        </label>
        <label className="flex items-center gap-2">
          <input type="radio" name="mode" checked={mode === 'text'} onChange={() => setMode('text')} />
          貼上日誌
        </label>
      </fieldset>
      {mode === 'file' ? (
        <label className="block text-sm">
          日誌檔案
          <input
            ref={picker}
            type="file"
            className="field mt-1"
            onChange={(event) => setFile(event.target.files?.[0] ?? null)}
          />
          <span className="mt-1 block text-muted">最大 10 MB 或 50,000 行，不支援壓縮檔。</span>
        </label>
      ) : (
        <label className="block text-sm">
          日誌內容
          <textarea
            className="field mt-1 min-h-40 font-mono text-[13px]"
            value={text}
            onChange={(event) => setText(event.target.value)}
            spellCheck={false}
          />
          <span className="mt-1 block text-muted">一行一筆，最多 {formatNumber(MAX_LINES)} 行。</span>
        </label>
      )}
      <div className="grid gap-4 text-sm sm:grid-cols-2">
        <label className="block">
          來源類型
          <select
            className="field mt-1"
            value={sourceType}
            onChange={(event) => setSourceType(event.target.value)}
          >
            <option value="" disabled>
              請選擇
            </option>
            {toOptions(sourceTypes).map((option) => (
              <option key={option.value} value={option.value}>
                {option.label}
              </option>
            ))}
          </select>
        </label>
        <label className="block">
          日誌時區
          <select
            className="field mt-1"
            value={timezone}
            onChange={(event) => setTimezone(event.target.value)}
          >
            {zones.map((zone) => (
              <option key={zone}>{zone}</option>
            ))}
          </select>
          <span className="mt-1 block text-muted">只用於沒有標明時區的日誌。</span>
        </label>
      </div>
      {problem && <p className="text-sm text-medium">{problem}</p>}
      <button className="btn btn-primary" disabled={!ready || upload.isPending}>
        匯入並偵測
      </button>
      {upload.isPending && <Loading label="正在匯入並執行偵測，大型檔案可能需要一分鐘" />}
      {upload.error && <ErrorNote error={upload.error} />}
      {upload.data && !upload.isPending && !upload.error && <Result result={upload.data} />}
    </form>
  )
}

function History({ canRetry }: { canRetry: boolean }) {
  const refresh = useRefresh()
  const { page, setPage } = useUrlFilters()
  const batches = useQuery({
    queryKey: ['ingest', 'batches', page],
    queryFn: () => request<Page<IngestBatch>>('/ingest/batches', { query: { page, page_size: PAGE_SIZE } }),
    placeholderData: keepPreviousData,
  })
  const retry = useMutation({
    mutationFn: (id: string) => request<IngestResult>(`/ingest/batches/${id}/detect`, { method: 'POST' }),
    onSettled: refresh,
  })
  return (
    <section aria-label="匯入紀錄" className="space-y-3">
      <h2>匯入紀錄</h2>
      {retry.error && <ErrorNote error={retry.error} />}
      <div className="rounded-lg border border-line bg-panel">
        {batches.isPending && <Loading />}
        {batches.error && (
          <div className="p-4">
            <ErrorNote error={batches.error} onRetry={() => void batches.refetch()} />
          </div>
        )}
        {batches.data?.items.length === 0 && <Empty title="還沒有匯入紀錄" />}
        {batches.data && batches.data.items.length > 0 && (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-line text-muted">
                <tr>
                  <th className="px-4 py-2 font-medium">檔案</th>
                  <th className="hidden px-4 py-2 font-medium sm:table-cell">時間</th>
                  <th className="hidden px-4 py-2 font-medium md:table-cell">匯入者</th>
                  <th className="px-4 py-2 font-medium">筆數</th>
                  <th className="px-4 py-2 font-medium">偵測</th>
                </tr>
              </thead>
              <tbody>
                {batches.data.items.map((batch) => (
                  <tr
                    key={batch.id}
                    data-testid="batch-row"
                    className="border-b border-line align-top last:border-0"
                  >
                    <td className="px-4 py-2.5">
                      <span className="break-all">{batch.filename ?? '直接送入的日誌'}</span>
                      <span className="block text-[13px] text-muted">
                        {sourceTypes[batch.source_type] ?? batch.source_type}
                      </span>
                    </td>
                    <td className="hidden px-4 py-2.5 whitespace-nowrap tabular-nums sm:table-cell">
                      {formatExact(batch.created_at)}
                    </td>
                    <td className="hidden px-4 py-2.5 md:table-cell">
                      {batch.created_by?.display_name ?? '系統'}
                    </td>
                    <td className="px-4 py-2.5">
                      {formatNumber(batch.accepted_count)}
                      <Rejected batch={batch} />
                    </td>
                    <td className="px-4 py-2.5">
                      <span className={batch.status === 'failed' ? 'text-medium' : ''}>
                        {batchStatus[batch.status]}
                      </span>
                      {canRetry && batch.status !== 'completed' && (
                        <button
                          type="button"
                          className="btn mt-1 block"
                          disabled={retry.isPending}
                          onClick={() => retry.mutate(batch.id)}
                        >
                          重新偵測
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {batches.data && <Pager total={batches.data.total} unit="次匯入" page={page} onPage={setPage} />}
      </div>
    </section>
  )
}

export function ImportPage() {
  const { user } = useAuth()
  const isAdmin = user?.role === 'admin'
  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center gap-x-6 gap-y-2">
        <h1>日誌</h1>
        <LogsTabs />
      </div>
      {isAdmin ? <ImportForm /> : <p className="text-sm text-muted">只有管理員能匯入日誌。</p>}
      <History canRetry={isAdmin} />
    </div>
  )
}
