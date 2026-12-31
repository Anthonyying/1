import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'
import { request } from '../../api/client'
import type { ManagedUser, Page, User } from '../../api/types'
import { Pager } from '../../components/Filters'
import { ErrorNote, Loading } from '../../components/States'
import { useAuth } from '../../lib/auth'
import { PAGE_SIZE, useUrlFilters } from '../../lib/filters'
import { formatExact } from '../../lib/format'
import { roleLabel } from '../../lib/labels'
import { MIN_PASSWORD, PasswordField } from '../account/PasswordField'
import { AdminTabs } from './AdminTabs'

const ROLES = Object.keys(roleLabel) as User['role'][]

function RoleField({
  value,
  disabled,
  onChange,
}: {
  value: User['role']
  disabled?: boolean
  onChange: (role: User['role']) => void
}) {
  return (
    <label className="block">
      角色
      <select
        className="field mt-1"
        value={value}
        disabled={disabled}
        onChange={(event) => onChange(event.target.value as User['role'])}
      >
        {ROLES.map((role) => (
          <option key={role} value={role}>
            {roleLabel[role]}
          </option>
        ))}
      </select>
    </label>
  )
}

function NameField({ value, onChange }: { value: string; onChange: (value: string) => void }) {
  return (
    <label className="block">
      顯示名稱
      <input
        className="field mt-1"
        value={value}
        maxLength={100}
        required
        onChange={(event) => onChange(event.target.value)}
      />
    </label>
  )
}

/** The names of people also appear on alerts and in the audit log. */
function useSave<T>(save: (body: T) => Promise<unknown>, onDone: () => void) {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: save,
    onSuccess: () => {
      for (const key of ['users', 'alerts', 'audit']) void queryClient.invalidateQueries({ queryKey: [key] })
      onDone()
    },
  })
}

function CreateUser({ onClose }: { onClose: () => void }) {
  const [username, setUsername] = useState('')
  const [name, setName] = useState('')
  const [role, setRole] = useState<User['role']>('user')
  const [password, setPassword] = useState('')
  const create = useSave((body: object) => request<ManagedUser>('/users', { method: 'POST', body }), onClose)
  const submit = (event: FormEvent) => {
    event.preventDefault()
    create.mutate({ username: username.trim(), display_name: name.trim(), role, password })
  }
  return (
    <form
      onSubmit={submit}
      aria-label="新增使用者"
      className="max-w-2xl space-y-4 rounded-lg border border-line bg-panel p-4 text-sm"
    >
      <h2>新增使用者</h2>
      <div className="grid gap-4 sm:grid-cols-2">
        <label className="block">
          帳號
          <input
            className="field mt-1"
            value={username}
            minLength={3}
            maxLength={64}
            required
            autoFocus
            autoComplete="off"
            onChange={(event) => setUsername(event.target.value)}
          />
          <span className="mt-1 block text-muted">英文字母、數字、點、底線或連字號，建立後不能修改。</span>
        </label>
        <NameField value={name} onChange={setName} />
        <RoleField value={role} onChange={setRole} />
        <PasswordField label="初始密碼" value={password} onChange={setPassword} />
      </div>
      {create.error && <ErrorNote error={create.error} />}
      <div className="flex gap-2">
        <button
          className="btn btn-primary"
          disabled={create.isPending || !name.trim() || password.length < MIN_PASSWORD}
        >
          建立使用者
        </button>
        <button type="button" className="btn" onClick={onClose}>
          取消
        </button>
      </div>
    </form>
  )
}

function EditUser({ target, onClose }: { target: ManagedUser; onClose: () => void }) {
  const [name, setName] = useState(target.display_name)
  const [role, setRole] = useState(target.role)
  const [active, setActive] = useState(target.is_active)
  const [password, setPassword] = useState('')
  const save = useSave(
    (body: object) => request<ManagedUser>(`/users/${target.id}`, { method: 'PATCH', body }),
    onClose,
  )
  const changes = {
    ...(name.trim() !== target.display_name && { display_name: name.trim() }),
    ...(role !== target.role && { role }),
    ...(active !== target.is_active && { is_active: active }),
    ...(password && { password }),
  }
  const valid = name.trim() && (!password || password.length >= MIN_PASSWORD)
  const submit = (event: FormEvent) => {
    event.preventDefault()
    save.mutate(changes)
  }
  return (
    <form
      onSubmit={submit}
      aria-label={`編輯 ${target.username}`}
      className="max-w-2xl space-y-4 rounded-lg border border-line bg-panel p-4 text-sm"
    >
      <h2 className="break-all">編輯 {target.username}</h2>
      <div className="grid gap-4 sm:grid-cols-2">
        <NameField value={name} onChange={setName} />
        <RoleField value={role} onChange={setRole} />
        <PasswordField
          label="重設密碼"
          hint="留空代表不變更。"
          required={false}
          value={password}
          onChange={setPassword}
        />
        <label className="flex items-center gap-2 self-center">
          <input type="checkbox" checked={active} onChange={(event) => setActive(event.target.checked)} />
          允許登入
        </label>
      </div>
      {(password || (target.is_active && !active)) && (
        <p className="text-medium">儲存後，這位使用者會立即被登出。</p>
      )}
      {save.error && <ErrorNote error={save.error} />}
      <div className="flex gap-2">
        <button
          className="btn btn-primary"
          disabled={save.isPending || !valid || Object.keys(changes).length === 0}
        >
          儲存變更
        </button>
        <button type="button" className="btn" onClick={onClose}>
          取消
        </button>
      </div>
    </form>
  )
}

export function UsersPage() {
  const { user } = useAuth()
  const { page, setPage } = useUrlFilters()
  const [form, setForm] = useState<'create' | ManagedUser | null>(null)
  const users = useQuery({
    queryKey: ['users', 'list', page],
    queryFn: () => request<Page<ManagedUser>>('/users', { query: { page, page_size: PAGE_SIZE } }),
    placeholderData: keepPreviousData,
  })
  const close = () => setForm(null)
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-x-6 gap-y-2">
        <h1>系統管理</h1>
        <AdminTabs />
        {form !== 'create' && (
          <button type="button" className="btn sm:ml-auto" onClick={() => setForm('create')}>
            新增使用者
          </button>
        )}
      </div>
      {form === 'create' && <CreateUser onClose={close} />}
      {form && form !== 'create' && <EditUser key={form.id} target={form} onClose={close} />}
      <section aria-label="使用者列表" className="rounded-lg border border-line bg-panel">
        {users.isPending && <Loading />}
        {users.error && (
          <div className="p-4">
            <ErrorNote error={users.error} onRetry={() => void users.refetch()} />
          </div>
        )}
        {users.data && (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-line text-muted">
                <tr>
                  <th className="px-4 py-2 font-medium">使用者</th>
                  <th className="px-4 py-2 font-medium">角色</th>
                  <th className="hidden px-4 py-2 font-medium sm:table-cell">狀態</th>
                  <th className="hidden px-4 py-2 font-medium md:table-cell">上次登入</th>
                  <th className="px-4 py-2">
                    <span className="sr-only">操作</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {users.data.items.map((item) => (
                  <tr key={item.id} data-testid="user-row" className="border-b border-line last:border-0">
                    <td className="px-4 py-2.5">
                      <span className="break-words">{item.display_name}</span>
                      <span className="block text-[13px] break-all text-muted">{item.username}</span>
                    </td>
                    <td className="px-4 py-2.5">{roleLabel[item.role]}</td>
                    <td className="hidden px-4 py-2.5 sm:table-cell">
                      {item.is_active ? '啟用中' : <span className="text-muted">已停用</span>}
                    </td>
                    <td className="hidden px-4 py-2.5 tabular-nums md:table-cell">
                      {item.last_login_at ? formatExact(item.last_login_at) : '從未登入'}
                    </td>
                    <td className="px-4 py-2.5 text-right">
                      {item.id === user?.id ? (
                        <span className="text-muted">你自己</span>
                      ) : (
                        <button
                          type="button"
                          className="btn"
                          aria-label={`編輯 ${item.username}`}
                          onClick={() => setForm(item)}
                        >
                          編輯
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {users.data && <Pager total={users.data.total} unit="位使用者" page={page} onPage={setPage} />}
      </section>
      <p className="text-sm text-muted">
        為避免失去管理權限，你不能在這裡修改自己的帳號。要變更自己的密碼，請點選右上角的名稱。
      </p>
    </div>
  )
}
