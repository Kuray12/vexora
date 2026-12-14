"use client"

import { useQuery, useQueryClient } from "@tanstack/react-query"
import { useRouter } from "next/navigation"
import { createContext, useCallback, useContext, useMemo, type ReactNode } from "react"

import { api, ApiError } from "@/lib/api"
import type { Me } from "@/lib/types"

interface AuthState {
  me: Me
  permissions: ReadonlySet<string>
  can: (...anyOf: string[]) => boolean
  refresh: () => Promise<void>
  logout: () => Promise<void>
}

const AuthContext = createContext<AuthState | null>(null)

export const ME_KEY = ["auth", "me"] as const

export function useMeQuery() {
  return useQuery<Me, ApiError>({
    queryKey: ME_KEY,
    queryFn: () => api<Me>("/auth/me"),
    retry: (count, err) => !(err instanceof ApiError && err.status === 401) && count < 2,
    staleTime: 30_000,
  })
}

export function AuthProvider({ me, children }: { me: Me; children: ReactNode }) {
  const qc = useQueryClient()
  const router = useRouter()
  const permissions = useMemo(() => new Set(me.permissions), [me.permissions])

  const refresh = useCallback(async () => {
    await qc.invalidateQueries({ queryKey: ME_KEY })
  }, [qc])

  const logout = useCallback(async () => {
    try {
      await api("/auth/logout", { method: "POST" })
    } catch {
      // Session may already be gone; proceed to the login page regardless.
    }
    qc.clear()
    router.replace("/login")
  }, [qc, router])

  const value = useMemo<AuthState>(
    () => ({
      me,
      permissions,
      can: (...anyOf: string[]) => anyOf.some((p) => permissions.has(p)),
      refresh,
      logout,
    }),
    [me, permissions, refresh, logout],
  )
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}

export function useAuth(): AuthState {
  const ctx = useContext(AuthContext)
  if (!ctx) throw new Error("useAuth must be used inside <AuthProvider>")
  return ctx
}
