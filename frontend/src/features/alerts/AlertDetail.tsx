import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { request } from "../../api/client";
import { STATUSES, type AiTask, type Alert, type AlertStatus } from "../../api/types";
import { SeverityTag } from "../../components/Severity";
import { ErrorNote, Loading } from "../../components/States";
import { useAuth } from "../../lib/auth";
import { formatTime } from "../../lib/format";
import { alertTypeLabel, statusLabel } from "../../lib/labels";
import { Answer } from "../assistant/Answer";
import { useAlertAnalysis } from "../assistant/api";

interface Note {
  id: string;
  content: string;
  created_at: string;
  author?: { username: string } | string | null;
  author_username?: string | null;
}
const TASKS: { task: AiTask; label: string }[] = [
  { task: "explain", label: "解釋這個警報" },
  { task: "risk", label: "評估風險" },
  { task: "remediation", label: "處理建議" },
  { task: "summary", label: "調查摘要" },
];
const authorOf = (note: Note) =>
  note.author_username ?? (typeof note.author === "string" ? note.author : note.author?.username) ?? "未知使用者";

export function AlertDetail({ id, onClose }: { id: string; onClose: () => void }) {
  const queryClient = useQueryClient();
  const { can } = useAuth();
  const editable = can("alerts:write");
  const [draft, setDraft] = useState("");
  const alert = useQuery({ queryKey: ["alerts", "detail", id], queryFn: () => request<Alert>(`/alerts/${id}`) });
  const notes = useQuery({
    queryKey: ["alerts", "notes", id],
    queryFn: () => request<Note[] | { items: Note[] }>(`/alerts/${id}/notes`),
    select: (data) => (Array.isArray(data) ? data : data.items),
  });
  const refresh = () => {
    void queryClient.invalidateQueries({ queryKey: ["alerts"] });
    void queryClient.invalidateQueries({ queryKey: ["dashboard"] });
  };
  const update = useMutation({
    mutationFn: (body: Partial<Pick<Alert, "status" | "is_false_positive">>) => request<Alert>(`/alerts/${id}`, { method: "PATCH", body }),
    onSuccess: refresh,
  });
  const addNote = useMutation({
    mutationFn: (content: string) => request(`/alerts/${id}/notes`, { method: "POST", body: { content } }),
    onSuccess: () => { setDraft(""); refresh(); },
  });
  const analysis = useAlertAnalysis(id);
  const submitNote = (event: FormEvent) => {
    event.preventDefault();
    if (draft.trim()) addNote.mutate(draft.trim());
  };

  const item = alert.data;
  return (
    <aside aria-label="警報詳情" className="min-w-0 rounded-lg border border-line bg-panel lg:sticky lg:top-20 lg:max-h-[calc(100dvh-6rem)] lg:overflow-y-auto">
      <div className="flex items-start justify-between gap-3 p-4">
        <h2 className="min-w-0 break-words">{item?.title ?? "警報詳情"}</h2>
        <button type="button" className="btn" onClick={onClose}>關閉詳情</button>
      </div>
      {alert.isPending && <Loading />}
      {alert.error && <div className="p-4 pt-0"><ErrorNote error={alert.error} onRetry={() => void alert.refetch()} /></div>}
      {item && (
        <div className="space-y-5 px-4 pb-5 text-sm">
          <dl className="grid grid-cols-2 gap-x-4 gap-y-3">
            <div><dt className="text-muted">等級</dt><dd><SeverityTag severity={item.severity} /></dd></div>
            <div><dt className="text-muted">風險分數</dt><dd>{Math.round(item.risk_score)}（滿分 100）</dd></div>
            <div><dt className="text-muted">類型</dt><dd>{alertTypeLabel(item.alert_type)}</dd></div>
            <div><dt className="text-muted">建立時間</dt><dd>{formatTime(item.created_at)}</dd></div>
            <div><dt className="text-muted">來源 IP</dt><dd className="break-all">{item.source_ip ?? "無"}</dd></div>
            <div><dt className="text-muted">帳號</dt><dd className="break-all">{item.username ?? "無"}</dd></div>
          </dl>
          {item.description && <p className="break-words">{item.description}</p>}

          <div className="space-y-3 rounded-md bg-raised p-3">
            <label className="flex items-center gap-3">
              <span className="shrink-0">處理狀態</span>
              <select className="field" value={item.status} disabled={!editable || update.isPending} onChange={(event) => update.mutate({ status: event.target.value as AlertStatus })}>
                {STATUSES.map((status) => <option key={status} value={status}>{statusLabel[status]}</option>)}
              </select>
            </label>
            <button type="button" className="btn w-full" aria-pressed={item.is_false_positive} disabled={!editable || update.isPending}
              onClick={() => update.mutate({ is_false_positive: !item.is_false_positive })}>
              {item.is_false_positive ? "取消誤報標記" : "標記為誤報"}
            </button>
            {!editable && <p className="text-muted">你的角色只能查看，不能修改警報。</p>}
            {update.error && <ErrorNote error={update.error} />}
          </div>

          <section aria-label="AI 分析" className="space-y-3">
            <h2>AI 分析</h2>
            <div className="flex flex-wrap gap-2">
              {TASKS.map(({ task, label }) => <button key={task} type="button" className="btn" disabled={analysis.isPending} onClick={() => analysis.mutate(task)}>{label}</button>)}
            </div>
            {analysis.isPending && <Loading label="分析中" />}
            {analysis.error && <ErrorNote error={analysis.error} />}
            {analysis.data && !analysis.isPending && <Answer answer={analysis.data} />}
          </section>

          {item.evidence != null && (
            <details>
              <summary className="font-semibold">偵測證據</summary>
              <pre className="mt-2 max-h-72 overflow-auto rounded-md bg-ground p-3 text-[13px] whitespace-pre-wrap break-all">{JSON.stringify(item.evidence, null, 2)}</pre>
            </details>
          )}

          <section aria-label="處理紀錄" className="space-y-3">
            <h2>處理紀錄</h2>
            {notes.error && <ErrorNote error={notes.error} onRetry={() => void notes.refetch()} />}
            {notes.data?.length === 0 && <p className="text-muted">還沒有紀錄。寫下你查到什麼、做了什麼，方便其他人接手。</p>}
            <ul className="space-y-3">
              {notes.data?.map((note) => (
                <li key={note.id} className="border-l-2 border-line pl-3">
                  <p className="break-words whitespace-pre-wrap">{note.content}</p>
                  <p className="text-[13px] text-muted">{authorOf(note)}，{formatTime(note.created_at)}</p>
                </li>
              ))}
            </ul>
            {editable && (
              <form onSubmit={submitNote} className="space-y-2">
                <textarea aria-label="新增處理紀錄" className="field min-h-20" maxLength={4000} value={draft} onChange={(event) => setDraft(event.target.value)} placeholder="例如：已封鎖來源 IP，並通知帳號擁有者" />
                {addNote.error && <ErrorNote error={addNote.error} />}
                <button className="btn btn-primary" disabled={!draft.trim() || addNote.isPending}>新增紀錄</button>
              </form>
            )}
          </section>
        </div>
      )}
    </aside>
  );
}
