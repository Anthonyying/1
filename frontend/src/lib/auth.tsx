import { useQueryClient } from '@tanstack/react-query'
import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react'
import { ApiError, request, setUnauthorizedHandler, token } from '../api/client'
import type { LoginResponse, User } from '../api/types'

interface Auth {
  user: User | null
  /** True while a stored token is being checked against the server. */
  checking: boolean
  /** Set when a stored token could not be checked because the backend is unreachable. */
  error: string | null
  /** Shown on the login page after a session was ended on purpose. */
  notice: string | null
  login: (username: string, password: string) => Promise<void>
  logout: () => Promise<void>
  /** Forgets a token the server has already revoked. */
  endSession: (notice: string) => void
}

const AuthContext = createContext<Auth | null>(null)

export function AuthProvider({ children }: { children: ReactNode }) {
  const queryClient = useQueryClient()
  const [user, setUser] = useState<User | null>(null)
  const [checking, setChecking] = useState(() => token.get() !== null)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)

  const reset = useCallback(() => {
    token.clear()
    setUser(null)
    queryClient.clear()
  }, [queryClient])

  useEffect(() => {
    setUnauthorizedHandler(reset)
    if (!token.get()) return
    request<User>('/auth/me')
      .then(setUser)
      .catch((cause: ApiError) => {
        if (cause.status !== 401) setError(cause.message)
      })
      .finally(() => setChecking(false))
  }, [reset])

  const value = useMemo<Auth>(
    () => ({
      user,
      checking,
      error,
      notice,
      login: async (username, password) => {
        const result = await request<LoginResponse>('/auth/login', {
          method: 'POST',
          body: { username, password },
        })
        token.set(result.access_token)
        setError(null)
        setNotice(null)
        setUser(result.user)
      },
      logout: async () => {
        try {
          await request('/auth/logout', { method: 'POST' })
        } finally {
          reset()
        }
      },
      endSession: (message) => {
        setNotice(message)
        reset()
      },
    }),
    [user, checking, error, notice, reset],
  )
  return <AuthContext value={value}>{children}</AuthContext>
}

export function useAuth(): Auth {
  const auth = useContext(AuthContext)
  if (!auth) throw new Error('useAuth must be used inside AuthProvider')
  return auth
}
