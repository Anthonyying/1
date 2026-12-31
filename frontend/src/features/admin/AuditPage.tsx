import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { request } from '../../api/client'
import type { AuditLog, ManagedUser, Page } from '../../api/types'
import { Pager, SelectFilter } from '../../components/Filters'
import { Empty, ErrorNote, Loading } from '../../components/States'
import { PAGE_SIZE, PERIODS, useUrlFilters } from '../../lib/filters'
import { formatExact, hoursAgo } from '../../lib/format'
import { auditActions, toOptions } from '../../lib/labels'
import { AdminTabs } from './AdminTabs'

/** The largest page the API allows. */
const USER_LIMIT = 100

export function AuditPage() {
  const { params, page, filtered, setPage, setOne, clear } = useUrlFilters()
  const period = params.get('period') ?? ''
  const filters = {
    action: params.get('action') ?? undefined,
    actor_id: params.get('actor_id') ?? undefined,
    page,
    page_size: PAGE_SIZE,
  }
  const logs = useQuery({
    queryKey: ['audit', filters, period],
    queryFn: () =>
      request<Page<AuditLog>>('/audit-logs', {
        query: { ...filters, from: period ? hoursAgo(Number(period)) : undefined },
      }),
    placeholderData: keepPreviousData,
  })
  const users = useQuery({
    queryKey: ['users', 'actors'],
    queryFn: () => request<Page<ManagedUser>>('/users', { query: { page_size: USER_LIMIT } }),
  })
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-x-6 gap-y-2">
        <h1>系統管理</h1>
        <AdminTabs />
      </div>
      <div className="flex flex-wrap gap-2">
        <SelectFilter
          label="操作"
          all="所有操作"
          options={toOptions(auditActions)}
          value={filters.action ?? ''}
          onChange={(value) => setOne('action', value)}
        />
        <SelectFilter
          label="操作者"
          all="所有操作者"
          options={(users.data?.items ?? []).map((user) => ({ value: user.id, label: user.username }))}
          value={filters.actor_id ?? ''}
          onChange={(value) => setOne('actor_id', value)}
        />
        <SelectFilter
          label="時間範圍"
          all="所有時間"
          options={PERIODS}
          value={period}
          onChange={(value) => setOne('period', value)}
        />
        {filtered && (
          <button type="button" className="btn" onClick={clear}>
            清除篩選
          </button>
        )}
      </div>
      <section aria-label="審計日誌列表" className="rounded-lg border border-line bg-panel">
        {logs.isPending && <Loading />}
        {logs.error && (
          <div className="p-4">
            <ErrorNote error={logs.error} onRetry={() => void logs.refetch()} />
          </div>
        )}
        {logs.data?.items.length === 0 && <Empty title="沒有符合條件的紀錄" />}
        {logs.data && logs.data.items.length > 0 && (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-line text-muted">
                <tr>
                  <th className="px-4 py-2 font-medium">時間</th>
                  <th className="px-4 py-2 font-medium">操作者</th>
                  <th className="px-4 py-2 font-medium">操作</th>
                  <th className="hidden px-4 py-2 font-medium sm:table-cell">結果</th>
                  <th className="hidden px-4 py-2 font-medium md:table-cell">來源 IP</th>
                </tr>
              </thead>
              <tbody>
                {logs.data.items.map((item) => (
                  <tr
                    key={item.id}
                    data-testid="audit-row"
                    className="border-b border-line align-top last:border-0"
                  >
                    <td className="px-4 py-2.5 tabular-nums sm:whitespace-nowrap">
                      {formatExact(item.created_at)}
                    </td>
                    <td className="px-4 py-2.5 break-all">{item.actor?.username ?? '系統或未登入'}</td>
                    <td className="px-4 py-2.5">
                      {auditActions[item.action] ?? item.action}
                      <details className="text-[13px] text-muted">
                        <summary className="whitespace-nowrap">詳細資料</summary>
                        <pre className="mt-1 max-w-xl break-all whitespace-pre-wrap">
                          {JSON.stringify(
                            {
                              target_type: item.target_type,
                              target_id: item.target_id,
                              request_id: item.request_id,
                              ...item.details,
                            },
                            null,
                            2,
                          )}
                        </pre>
                      </details>
                    </td>
                    <td
                      className={`hidden px-4 py-2.5 sm:table-cell ${item.outcome === 'failure' ? 'text-high' : ''}`}
                    >
                      {item.outcome === 'failure' ? '失敗' : '成功'}
                    </td>
                    <td className="hidden px-4 py-2.5 tabular-nums md:table-cell">
                      {item.ip_address ?? '無'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {logs.data && (
          <Pager total={logs.data.total} unit="筆紀錄" page={page} onPage={setPage} testId="audit-total" />
        )}
      </section>
    </div>
  )
}
