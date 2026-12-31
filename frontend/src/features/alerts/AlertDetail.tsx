import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'
import { request } from '../../api/client'
import type { Alert, AlertNote, AlertStatus, Page } from '../../api/types'
import { SeverityTag } from '../../components/Severity'
import { ErrorNote, Loading } from '../../components/States'
import { useAuth } from '../../lib/auth'
import { formatNumber, formatTime } from '../../lib/format'
import { eventTypeLabel, statusLabel } from '../../lib/labels'
import { nextStatuses } from '../../lib/transitions'
import { AnalysisResult } from '../assistant/Answer'
import { useEventAnalysis } from '../assistant/api'
import { useAssignable } from './api'

const nameOf = (status: string | null) =>
  status && status in statusLabel ? statusLabel[status as AlertStatus] : status

function describe(note: AlertNote): string | null {
  switch (note.kind) {
    case 'status_change':
      return `狀態從「${nameOf(note.old_value)}」改為「${nameOf(note.new_value)}」`
    case 'assignment':
      return note.new_value ? `負責人改為「${note.new_value}」` : '移除了負責人'
    case 'false_positive':
      return note.new_value === 'true' ? '標記為誤報' : '取消誤報標記'
    default:
      return null
  }
}

function FalsePositive({
  alert,
  onSave,
  pending,
}: {
  alert: Alert
  onSave: (body: { value: boolean; reason: string }) => void
  pending: boolean
}) {
  const [open, setOpen] = useState(false)
  const [reason, setReason] = useState('')
  const label = alert.is_false_positive ? '取消誤報標記' : '標記為誤報'
  if (!open)
    return (
      <button type="button" className="btn w-full" disabled={pending} onClick={() => setOpen(true)}>
        {label}
      </button>
    )
  return (
    <form
      className="space-y-2"
      onSubmit={(event) => {
        event.preventDefault()
        onSave({ value: !alert.is_false_positive, reason: reason.trim() })
      }}
    >
      <label className="block">
        原因
        <input
          className="field mt-1"
          value={reason}
          onChange={(event) => setReason(event.target.value)}
          maxLength={1000}
          required
          autoFocus
        />
      </label>
      <p className="text-muted">
        {alert.is_false_positive ? '警報會回到「調查中」。' : '警報會改為「已關閉」，並且不再計入風險分數。'}
      </p>
      <div className="flex gap-2">
        <button className="btn btn-primary" disabled={!reason.trim() || pending}>
          {label}
        </button>
        <button type="button" className="btn" onClick={() => setOpen(false)}>
          取消
        </button>
      </div>
    </form>
  )
}

export function AlertDetail({ id, onClose }: { id: string; onClose: () => void }) {
  const queryClient = useQueryClient()
  const { user } = useAuth()
  const [draft, setDraft] = useState('')
  const alert = useQuery({
    queryKey: ['alerts', 'detail', id],
    queryFn: () => request<Alert>(`/alerts/${id}`),
  })
  const notes = useQuery({
    queryKey: ['alerts', 'notes', id],
    queryFn: () => request<AlertNote[] | Page<AlertNote>>(`/alerts/${id}/notes`),
    select: (data) => (Array.isArray(data) ? data : data.items),
  })
  const refresh = () => {
    void queryClient.invalidateQueries({ queryKey: ['alerts'] })
    void queryClient.invalidateQueries({ queryKey: ['dashboard'] })
  }
  const assignable = useAssignable()
  const update = useMutation({
    mutationFn: (body: { status: AlertStatus } | { assignee_id: string | null }) =>
      request(`/alerts/${id}`, { method: 'PATCH', body }),
    onSettled: refresh,
  })
  const setFalsePositive = useMutation({
    mutationFn: (body: { value: boolean; reason: string }) =>
      request(`/alerts/${id}/false-positive`, { method: 'PUT', body }),
    onSettled: refresh,
  })
  const addNote = useMutation({
    mutationFn: (body: string) => request(`/alerts/${id}/notes`, { method: 'POST', body: { body } }),
    onSuccess: () => {
      setDraft('')
      refresh()
    },
  })
  const analysis = useEventAnalysis()
  const submitNote = (event: FormEvent) => {
    event.preventDefault()
    if (draft.trim()) addNote.mutate(draft.trim())
  }

  const item = alert.data
  const choices = item && user && !item.is_false_positive ? nextStatuses(item.status, user.role) : []
  // A deactivated user can still hold an alert, so always offer the current one.
  const people = assignable.data ?? []
  const holder = item?.assignee
  const candidates =
    holder && !people.some((person) => person.id === holder.id) ? [holder, ...people] : people
  const saving = update.isPending || setFalsePositive.isPending
  const problem = update.error ?? setFalsePositive.error
  return (
    <aside
      aria-label="警報詳情"
      className="min-w-0 rounded-lg border border-line bg-panel lg:sticky lg:top-20 lg:max-h-[calc(100dvh-6rem)] lg:overflow-y-auto"
    >
      <div className="flex items-start justify-between gap-3 p-4">
        <h2 className="min-w-0 break-words">{item?.title ?? '警報詳情'}</h2>
        <button type="button" className="btn" onClick={onClose}>
          關閉詳情
        </button>
      </div>
      {alert.isPending && <Loading />}
      {alert.error && (
        <div className="p-4 pt-0">
          <ErrorNote error={alert.error} onRetry={() => void alert.refetch()} />
        </div>
      )}
      {item && (
        <div className="space-y-5 px-4 pb-5 text-sm">
          <dl className="grid grid-cols-2 gap-x-4 gap-y-3">
            <div>
              <dt className="text-muted">等級</dt>
              <dd>
                <SeverityTag severity={item.severity} />
              </dd>
            </div>
            <div>
              <dt className="text-muted">風險分數</dt>
              <dd>{item.risk_score}（滿分 100）</dd>
            </div>
            <div>
              <dt className="text-muted">類型</dt>
              <dd>{eventTypeLabel(item.event_type)}</dd>
            </div>
            <div>
              <dt className="text-muted">相關活動</dt>
              <dd>{formatNumber(item.event_count)} 筆</dd>
            </div>
            <div>
              <dt className="text-muted">來源 IP</dt>
              <dd className="break-all">{item.source_ip ?? '無'}</dd>
            </div>
            <div>
              <dt className="text-muted">帳號</dt>
              <dd className="break-all">{item.username ?? '無'}</dd>
            </div>
            <div>
              <dt className="text-muted">首次發生</dt>
              <dd>{formatTime(item.first_seen)}</dd>
            </div>
            <div>
              <dt className="text-muted">最近發生</dt>
              <dd>{formatTime(item.last_seen)}</dd>
            </div>
          </dl>

          {item.reasons.length > 0 && (
            <section aria-label="偵測依據">
              <h2>偵測依據</h2>
              <ul className="mt-1 list-disc space-y-1 pl-5">
                {item.reasons.map((reason) => (
                  <li key={reason.code} className="break-words">
                    {reason.description}
                  </li>
                ))}
              </ul>
            </section>
          )}

          <div className="space-y-3 rounded-md bg-raised p-3">
            <label className="flex items-center gap-3">
              <span className="shrink-0">處理狀態</span>
              <select
                className="field"
                value={item.status}
                disabled={saving || choices.length === 0}
                onChange={(event) => update.mutate({ status: event.target.value as AlertStatus })}
              >
                {[item.status, ...choices].map((status) => (
                  <option key={status} value={status}>
                    {statusLabel[status]}
                  </option>
                ))}
              </select>
            </label>
            {choices.length === 0 && (
              <p className="text-muted">
                {item.is_false_positive
                  ? '要變更狀態，請先取消誤報標記。'
                  : '已關閉的警報只有管理員能重新開啟。'}
              </p>
            )}
            <label className="flex items-center gap-3">
              <span className="shrink-0">負責人</span>
              <select
                className="field"
                value={holder?.id ?? ''}
                disabled={saving}
                onChange={(event) => update.mutate({ assignee_id: event.target.value || null })}
              >
                <option value="">未指派</option>
                {candidates.map((person) => (
                  <option key={person.id} value={person.id}>
                    {person.id === user?.id ? `${person.display_name}（我）` : person.display_name}
                  </option>
                ))}
              </select>
            </label>
            {assignable.error && (
              <ErrorNote error={assignable.error} onRetry={() => void assignable.refetch()} />
            )}
            <FalsePositive
              key={String(item.is_false_positive)}
              alert={item}
              pending={saving}
              onSave={(body) => setFalsePositive.mutate(body)}
            />
            {problem && <ErrorNote error={problem} />}
          </div>

          <section aria-label="AI 分析" className="space-y-3">
            <h2>AI 分析</h2>
            {!analysis.data && <p className="text-muted">說明這個警報的意義、風險與處理步驟。</p>}
            <button
              type="button"
              className="btn"
              disabled={analysis.isPending}
              onClick={() => analysis.mutate(item.event_id)}
            >
              {analysis.data ? '重新分析' : '分析這個警報'}
            </button>
            {analysis.isPending && <Loading label="分析中" />}
            {analysis.error && <ErrorNote error={analysis.error} />}
            {analysis.data && !analysis.isPending && <AnalysisResult analysis={analysis.data} />}
          </section>

          <section aria-label="處理紀錄" className="space-y-3">
            <h2>處理紀錄</h2>
            {notes.error && <ErrorNote error={notes.error} onRetry={() => void notes.refetch()} />}
            {notes.data?.length === 0 && (
              <p className="text-muted">還沒有紀錄。寫下你查到什麼、做了什麼，方便其他人接手。</p>
            )}
            <ul className="space-y-3">
              {notes.data?.map((note) => {
                const action = describe(note)
                return (
                  <li key={note.id} className="border-l-2 border-line pl-3">
                    {action && <p>{action}</p>}
                    {note.body && <p className="break-words whitespace-pre-wrap">{note.body}</p>}
                    <p className="text-[13px] text-muted">
                      {note.author?.display_name ?? '系統'}，{formatTime(note.created_at)}
                    </p>
                  </li>
                )
              })}
            </ul>
            <form onSubmit={submitNote} className="space-y-2">
              <textarea
                aria-label="新增處理紀錄"
                className="field min-h-20"
                maxLength={4000}
                value={draft}
                onChange={(event) => setDraft(event.target.value)}
                placeholder="例如：已封鎖來源 IP，並通知帳號擁有者"
              />
              {addNote.error && <ErrorNote error={addNote.error} />}
              <button className="btn btn-primary" disabled={!draft.trim() || addNote.isPending}>
                新增紀錄
              </button>
            </form>
          </section>
        </div>
      )}
    </aside>
  )
}
