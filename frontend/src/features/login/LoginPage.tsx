import { useMutation } from '@tanstack/react-query'
import type { FormEvent } from 'react'
import { Logo } from '../../components/Shell'
import { ErrorNote } from '../../components/States'
import { useAuth } from '../../lib/auth'

export function LoginPage() {
  const { login, error, notice } = useAuth()
  const signIn = useMutation({
    mutationFn: (form: { username: string; password: string }) => login(form.username, form.password),
  })
  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    const form = new FormData(event.currentTarget)
    signIn.mutate({ username: String(form.get('username')).trim(), password: String(form.get('password')) })
  }
  const problem = signIn.error ?? (error ? new Error(error) : null)
  return (
    <main className="grid min-h-dvh place-items-center px-4">
      <form onSubmit={submit} className="w-full max-w-sm rounded-lg border border-line bg-panel p-7">
        <Logo />
        <h1 className="mt-6">登入監控平台</h1>
        {notice && (
          <p role="status" className="mt-3 text-sm">
            {notice}
          </p>
        )}
        <label className="mt-5 block text-sm">
          使用者名稱
          <input className="field mt-1 py-2" name="username" autoComplete="username" required autoFocus />
        </label>
        <label className="mt-4 block text-sm">
          密碼
          <input
            className="field mt-1 py-2"
            name="password"
            type="password"
            autoComplete="current-password"
            required
          />
        </label>
        {problem && (
          <div className="mt-4">
            <ErrorNote error={problem} />
          </div>
        )}
        <button className="btn btn-primary mt-6 w-full py-2" disabled={signIn.isPending}>
          {signIn.isPending ? '登入中…' : '登入'}
        </button>
        <p className="mt-4 text-[13px] text-muted">帳號由管理員建立。忘記密碼時，請聯絡你的管理員。</p>
      </form>
    </main>
  )
}
