import { useMutation } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'
import { request } from '../../api/client'
import { ErrorNote } from '../../components/States'
import { useAuth } from '../../lib/auth'
import { roleLabel } from '../../lib/labels'
import { MIN_PASSWORD, PasswordField } from './PasswordField'

export function AccountPage() {
  const { user, endSession } = useAuth()
  const [current, setCurrent] = useState('')
  const [next, setNext] = useState('')
  const [repeated, setRepeated] = useState('')
  const change = useMutation({
    mutationFn: () =>
      request('/auth/change-password', {
        method: 'POST',
        body: { current_password: current, new_password: next },
      }),
    // The server has just revoked this token along with every other one.
    onSuccess: () => endSession('密碼已變更，請用新密碼登入。'),
  })
  const mismatch = repeated !== '' && next !== repeated
  const submit = (event: FormEvent) => {
    event.preventDefault()
    change.mutate()
  }
  return (
    <div className="max-w-md space-y-5">
      <h1>我的帳號</h1>
      <p className="text-sm text-muted">
        {user?.username}，{user && roleLabel[user.role]}
      </p>
      <form onSubmit={submit} className="space-y-4 text-sm">
        <h2>變更密碼</h2>
        <label className="block">
          目前的密碼
          <input
            type="password"
            className="field mt-1"
            value={current}
            maxLength={128}
            required
            autoComplete="current-password"
            onChange={(event) => setCurrent(event.target.value)}
          />
        </label>
        <PasswordField label="新密碼" value={next} onChange={setNext} />
        <label className="block">
          再輸入一次
          <input
            type="password"
            className="field mt-1"
            value={repeated}
            maxLength={128}
            required
            autoComplete="new-password"
            onChange={(event) => setRepeated(event.target.value)}
          />
        </label>
        {mismatch && <p className="text-medium">兩次輸入的新密碼不同。</p>}
        {change.error && <ErrorNote error={change.error} />}
        <button
          className="btn btn-primary"
          disabled={change.isPending || !current || next.length < MIN_PASSWORD || next !== repeated}
        >
          變更密碼
        </button>
        <p className="text-muted">變更後，所有裝置都需要重新登入。</p>
      </form>
    </div>
  )
}
