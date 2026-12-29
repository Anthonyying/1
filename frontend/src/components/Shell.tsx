import { useMutation } from '@tanstack/react-query'
import { Link, NavLink, Outlet } from 'react-router'
import { useAuth } from '../lib/auth'
import { useLiveAlerts, type LiveState } from '../lib/live'

const links = [
  { to: '/', label: '監控總覽' },
  { to: '/alerts', label: '警報管理' },
  { to: '/logs', label: '日誌' },
  { to: '/assistant', label: 'AI 助手' },
  { to: '/reports', label: '報告中心' },
]
const adminLinks = [{ to: '/admin', label: '系統管理' }]
const live: Record<LiveState, { label: string; color: string }> = {
  connecting: { label: '連線中', color: 'bg-muted' },
  live: { label: '即時更新中', color: 'bg-good' },
  offline: { label: '即時更新中斷，重新連線中', color: 'bg-medium' },
}

export function Logo() {
  return (
    <span className="flex items-center gap-2 font-semibold">
      <svg width="22" height="22" viewBox="0 0 32 32" aria-hidden="true">
        <path d="M5 9v14M12 13v10M19 5v18M26 16v7" stroke="#338ced" strokeWidth="3.5" strokeLinecap="round" />
      </svg>
      Sentinel AI
    </span>
  )
}

export function Shell() {
  const { user, logout } = useAuth()
  const state = live[useLiveAlerts()]
  const signOut = useMutation({ mutationFn: logout })
  return (
    <div className="min-h-dvh">
      <header className="sticky top-0 z-20 border-b border-line bg-ground">
        <div className="mx-auto flex max-w-[1500px] flex-wrap items-center gap-x-6 gap-y-1 px-4 pt-2 md:px-6">
          <Logo />
          <nav
            aria-label="主選單"
            className="order-last -mx-1 flex w-full gap-1 overflow-x-auto md:order-none md:mx-0 md:w-auto"
          >
            {[...links, ...(user?.role === 'admin' ? adminLinks : [])].map((link) => (
              <NavLink
                key={link.to}
                to={link.to}
                end={link.to === '/'}
                className={({ isActive }) =>
                  `shrink-0 border-b-2 px-2 sm:px-3 py-2.5 text-sm font-medium ${isActive ? 'border-accent text-ink' : 'border-transparent text-muted hover:text-ink'}`
                }
              >
                {link.label}
              </NavLink>
            ))}
          </nav>
          <div className="ml-auto flex items-center gap-3 text-sm">
            <span role="status" className="flex items-center gap-2 text-muted">
              <span className={`size-2 rounded-full ${state.color}`} />
              <span className="sr-only sm:not-sr-only">{state.label}</span>
            </span>
            <Link to="/account" className="hover:underline">
              {user?.display_name}
            </Link>
            <button
              type="button"
              className="btn"
              disabled={signOut.isPending}
              onClick={() => signOut.mutate()}
            >
              登出
            </button>
          </div>
        </div>
      </header>
      <main className="mx-auto max-w-[1500px] px-4 py-5 md:px-6">
        <Outlet />
      </main>
    </div>
  )
}
