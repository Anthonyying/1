import { useQuery } from '@tanstack/react-query'

async function fetchHealth(): Promise<unknown> {
  const response = await fetch('/api/v1/health')
  if (!response.ok) throw new Error(`HTTP ${response.status}`)
  return response.json()
}

export function App() {
  const health = useQuery({ queryKey: ['health'], queryFn: fetchHealth, retry: false })
  const label = health.isPending ? '檢查中' : health.isSuccess ? '已連線' : '無法連線'

  return (
    <main className="flex min-h-screen flex-col items-center justify-center gap-3 bg-slate-950 text-slate-100">
      <h1 className="text-3xl font-semibold">Sentinel AI</h1>
      <p className="text-slate-400">專案骨架，功能頁面尚未實作。</p>
      <p role="status">後端狀態：{label}</p>
    </main>
  )
}
