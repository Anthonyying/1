import { useMutation } from '@tanstack/react-query'
import { useEffect, useRef, useState, type FormEvent } from 'react'
import type { QueryAnswer, ChatTurn } from '../../api/types'
import { ErrorNote, Loading } from '../../components/States'
import { Answer } from './Answer'
import { askAssistant, useAiStatus } from './api'

const EXAMPLES = [
  '過去 24 小時有哪些嚴重事件？',
  '有哪些還沒處理的暴力破解事件？',
  '哪些來源 IP 風險最高？',
  '遇到異常登入時該怎麼處理？',
]
const HISTORY_LIMIT = 10

type Entry = { role: 'user'; content: string } | { role: 'assistant'; content: string; answer: QueryAnswer }

export function AssistantPage() {
  const status = useAiStatus()
  const [entries, setEntries] = useState<Entry[]>([])
  const [draft, setDraft] = useState('')
  const end = useRef<HTMLDivElement>(null)
  const ask = useMutation({
    mutationFn: ({ question, history }: { question: string; history: ChatTurn[] }) =>
      askAssistant(question, history),
    onSuccess: (answer) =>
      setEntries((current) => [...current, { role: 'assistant', content: answer.answer, answer }]),
    onError: (_error, { question }) => {
      // Put the question back so it can be edited and sent again.
      setEntries((current) => current.slice(0, -1))
      setDraft(question)
    },
  })
  useEffect(() => {
    // Braces matter: newer browsers return a promise here, and an effect may only return a cleanup.
    void end.current?.scrollIntoView({ block: 'nearest' })
  }, [entries, ask.isPending])

  const send = (question: string) => {
    if (!question || ask.isPending) return
    const history = entries.slice(-HISTORY_LIMIT).map(({ role, content }) => ({ role, content }))
    setEntries((current) => [...current, { role: 'user', content: question }])
    setDraft('')
    ask.mutate({ question, history })
  }
  const submit = (event: FormEvent) => {
    event.preventDefault()
    send(draft.trim())
  }

  return (
    <div className="mx-auto flex min-h-[calc(100dvh-8rem)] max-w-3xl flex-col">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h1>AI 資安助手</h1>
        {entries.length > 0 && (
          <button
            type="button"
            className="btn"
            disabled={ask.isPending}
            onClick={() => {
              setEntries([])
              ask.reset()
            }}
          >
            清除對話
          </button>
        )}
      </div>
      {status.data && (
        <p className="mt-1 text-sm text-muted" data-testid="ai-mode">
          {status.data.is_mock
            ? '目前是模擬模式：用平台上的事件資料和固定規則回答，沒有使用語言模型。設定 API 金鑰後即可改用語言模型。'
            : `使用 ${status.data.model}。`}
        </p>
      )}
      {status.error && (
        <div className="mt-3">
          <ErrorNote error={status.error} onRetry={() => void status.refetch()} />
        </div>
      )}

      <div className="flex-1 space-y-6 py-6" aria-live="polite">
        {entries.length === 0 && (
          <div>
            <p>可以查詢平台上的事件，或請助手說明威脅和處理方式。</p>
            <div className="mt-3 flex flex-wrap gap-2">
              {EXAMPLES.map((example) => (
                <button
                  key={example}
                  type="button"
                  className="btn whitespace-normal text-left"
                  onClick={() => send(example)}
                >
                  {example}
                </button>
              ))}
            </div>
          </div>
        )}
        {entries.map((entry, index) =>
          entry.role === 'user' ? (
            <p
              key={index}
              className="ml-auto w-fit max-w-[85%] rounded-lg bg-raised px-4 py-2 break-words whitespace-pre-wrap"
            >
              {entry.content}
            </p>
          ) : (
            <Answer key={index} answer={entry.answer} />
          ),
        )}
        {ask.isPending && <Loading label="正在查詢事件並整理答案" />}
        {ask.error && <ErrorNote error={ask.error} />}
        <div ref={end} />
      </div>

      <form onSubmit={submit} className="sticky bottom-0 flex gap-2 border-t border-line bg-ground py-3">
        <input
          aria-label="輸入問題"
          className="field py-2"
          maxLength={2000}
          value={draft}
          onChange={(event) => setDraft(event.target.value)}
          placeholder="輸入問題"
        />
        <button className="btn btn-primary" disabled={!draft.trim() || ask.isPending}>
          送出問題
        </button>
      </form>
    </div>
  )
}
