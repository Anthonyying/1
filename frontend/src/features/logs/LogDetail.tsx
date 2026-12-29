import { useQuery } from '@tanstack/react-query'
import type { ReactNode } from 'react'
import { request } from '../../api/client'
import type { LogEntry } from '../../api/types'
import { ErrorNote, Loading } from '../../components/States'
import { formatBytes, formatExact } from '../../lib/format'
import { logCategories, outcomes, sourceTypes } from '../../lib/labels'

function Fact({ label, children }: { label: string; children: ReactNode }) {
  if (children === null || children === undefined) return null
  return (
    <div className="min-w-0">
      <dt className="text-muted">{label}</dt>
      <dd className="break-words">{children}</dd>
    </div>
  )
}

export function LogDetail({
  id,
  onClose,
  onFilter,
}: {
  id: string
  onClose: () => void
  onFilter: (name: 'q' | 'username', value: string) => void
}) {
  const log = useQuery({ queryKey: ['logs', 'detail', id], queryFn: () => request<LogEntry>(`/logs/${id}`) })
  const item = log.data
  return (
    <aside
      aria-label="日誌詳情"
      className="min-w-0 rounded-lg border border-line bg-panel lg:sticky lg:top-20 lg:max-h-[calc(100dvh-6rem)] lg:overflow-y-auto"
    >
      <div className="flex items-start justify-between gap-3 p-4">
        <h2>日誌詳情</h2>
        <button type="button" className="btn" onClick={onClose}>
          關閉詳情
        </button>
      </div>
      {log.isPending && <Loading />}
      {log.error && (
        <div className="p-4 pt-0">
          <ErrorNote error={log.error} onRetry={() => void log.refetch()} />
        </div>
      )}
      {item && (
        <div className="space-y-5 px-4 pb-5 text-sm">
          <p className="break-words">{item.message}</p>
          <dl className="grid grid-cols-2 gap-x-4 gap-y-3">
            <Fact label="發生時間">{formatExact(item.occurred_at)}</Fact>
            <Fact label="匯入時間">{formatExact(item.ingested_at)}</Fact>
            <Fact label="來源類型">{sourceTypes[item.source_type] ?? item.source_type}</Fact>
            <Fact label="類別">{logCategories[item.category] ?? item.category}</Fact>
            <Fact label="動作">{item.action}</Fact>
            <Fact label="結果">{outcomes[item.outcome] ?? item.outcome}</Fact>
            <Fact label="來源 IP">{item.source_ip}</Fact>
            <Fact label="帳號">{item.username}</Fact>
            <Fact label="主機">{item.hostname}</Fact>
            <Fact label="程序">{item.process}</Fact>
            <Fact label="目的 IP">{item.dest_ip}</Fact>
            <Fact label="目的連接埠">{item.dest_port}</Fact>
            <Fact label="HTTP 方法">{item.http_method}</Fact>
            <Fact label="HTTP 狀態碼">{item.http_status}</Fact>
            <Fact label="路徑">{item.http_path}</Fact>
            <Fact label="User-Agent">{item.user_agent}</Fact>
            <Fact label="接收流量">{item.bytes_in === null ? null : formatBytes(item.bytes_in)}</Fact>
            <Fact label="送出流量">{item.bytes_out === null ? null : formatBytes(item.bytes_out)}</Fact>
            <Fact label="事件代碼">{item.event_code}</Fact>
          </dl>
          <div className="flex flex-wrap gap-2">
            {item.source_ip && (
              <button type="button" className="btn" onClick={() => onFilter('q', item.source_ip!)}>
                搜尋這個 IP
              </button>
            )}
            {item.username && (
              <button type="button" className="btn" onClick={() => onFilter('username', item.username!)}>
                搜尋這個帳號
              </button>
            )}
          </div>
          <section aria-label="原始日誌" className="space-y-1">
            <h2>原始日誌</h2>
            <pre className="max-h-80 overflow-auto rounded-md bg-ground p-3 text-[13px] break-all whitespace-pre-wrap">
              {item.raw}
            </pre>
          </section>
          {Object.keys(item.attributes).length > 0 && (
            <section aria-label="其他欄位" className="space-y-1">
              <h2>其他欄位</h2>
              <pre className="max-h-80 overflow-auto rounded-md bg-ground p-3 text-[13px] break-all whitespace-pre-wrap">
                {JSON.stringify(item.attributes, null, 2)}
              </pre>
            </section>
          )}
        </div>
      )}
    </aside>
  )
}
