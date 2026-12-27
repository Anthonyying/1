import { useQueryClient } from "@tanstack/react-query";
import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { ApiError, request, setUnauthorizedHandler, token } from "../api/client";
import type { LoginResponse, User } from "../api/types";

interface Auth {
  user: User | null;
  /** True while a stored token is being checked against the server. */
  checking: boolean;
  /** Set when a stored token could not be checked because the backend is unreachable. */
  error: string | null;
  login: (username: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
  can: (permission: string) => boolean;
}

const AuthContext = createContext<Auth | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const queryClient = useQueryClient();
  const [user, setUser] = useState<User | null>(null);
  const [checking, setChecking] = useState(() => token.get() !== null);
  const [error, setError] = useState<string | null>(null);

  const reset = useCallback(() => {
    token.clear();
    setUser(null);
    queryClient.clear();
  }, [queryClient]);

  useEffect(() => {
    setUnauthorizedHandler(reset);
    if (!token.get()) return;
    request<User>("/auth/me")
      .then(setUser)
      .catch((cause: ApiError) => {
        if (cause.status !== 401) setError(cause.message);
      })
      .finally(() => setChecking(false));
  }, [reset]);

  const value = useMemo<Auth>(
    () => ({
      user,
      checking,
      error,
      login: async (username, password) => {
        const result = await request<LoginResponse>("/auth/login", { method: "POST", body: { username, password } });
        token.set(result.access_token);
        setError(null);
        // /auth/me carries the permission list, which the login response may omit.
        setUser(await request<User>("/auth/me"));
      },
      logout: async () => {
        try {
          await request("/auth/logout", { method: "POST" });
        } finally {
          reset();
        }
      },
      can: (permission) =>
        user !== null && (user.role === "admin" || (user.permissions?.includes(permission) ?? false)),
    }),
    [user, checking, error, reset],
  );
  return <AuthContext value={value}>{children}</AuthContext>;
}

export function useAuth(): Auth {
  const auth = useContext(AuthContext);
  if (!auth) throw new Error("useAuth must be used inside AuthProvider");
  return auth;
}
