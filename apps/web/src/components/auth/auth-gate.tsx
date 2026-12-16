"use client"

import { useQueryClient } from "@tanstack/react-query"
import { useRouter } from "next/navigation"
import { KeyRound, LogOut, ShieldCheck } from "lucide-react"
import { useEffect, type ReactNode } from "react"

import { AuthLayout } from "@/components/auth/auth-layout"
import { MfaEnrollment } from "@/components/auth/mfa-enrollment"
import { PasswordChangeForm } from "@/components/auth/password-change-form"
import { AppShell } from "@/components/layout/app-shell"
import { Logo } from "@/components/brand/logo"
import { Button } from "@/components/ui/button"
import { ErrorState, LoadingState } from "@/components/ui/states"
import { api, ApiError } from "@/lib/api"
import { AuthProvider, ME_KEY, useMeQuery } from "@/lib/auth"
import type { Me } from "@/lib/types"

/**
 * Resolves the session (GET /auth/me) and decides what to render:
 * loading → sign-in redirect → forced account step → application shell.
 */
export function AuthGate({ children }: { children: ReactNode }) {
  const me = useMeQuery()
  const router = useRouter()

  const unauthenticated = me.error instanceof ApiError && me.error.status === 401
  useEffect(() => {
    if (unauthenticated) {
      const next = window.location.pathname + window.location.search
      router.replace(`/login?next=${encodeURIComponent(next)}`)
    }
  }, [unauthenticated, router])

  if (me.isPending || unauthenticated) {
    return (
      <div className="flex min-h-svh flex-col items-center justify-center gap-4">
        <Logo className="h-6 opacity-80" />
        <LoadingState label="Verifying session…" className="py-0" />
      </div>
    )
  }
  if (me.isError) {
    return (
      <div className="flex min-h-svh items-center justify-center">
        <ErrorState error={me.error} onRetry={() => void me.refetch()} />
      </div>
    )
  }
  if (me.data.restrictions.length > 0) return <RestrictedFlow me={me.data} />

  return (
    <AuthProvider me={me.data}>
      <AppShell>{children}</AppShell>
    </AuthProvider>
  )
}

function RestrictedFlow({ me }: { me: Me }) {
  const qc = useQueryClient()
  const router = useRouter()
  const refresh = () => qc.invalidateQueries({ queryKey: ME_KEY })
  const step = me.restrictions[0]

  async function signOut() {
    try {
      await api("/auth/logout", { method: "POST" })
    } finally {
      qc.clear()
      router.replace("/login")
    }
  }

  return (
    <AuthLayout>
      <div className="flex flex-col gap-6">
        <div>
          <div className="mb-3 flex size-9 items-center justify-center rounded-md border bg-muted">
            {step === "password_change_required"
              ? <KeyRound className="size-4 text-primary" aria-hidden />
              : <ShieldCheck className="size-4 text-primary" aria-hidden />}
          </div>
          <h2 className="text-xl font-semibold tracking-tight">
            {step === "password_change_required" ? "Set a new password" : "Set up multi-factor authentication"}
          </h2>
          <p className="mt-1 text-sm text-muted-foreground">
            {step === "password_change_required"
              ? "Your account uses a temporary password. Choose a new one to continue."
              : "Your organisation requires multi-factor authentication for every account."}
          </p>
          <p className="mt-2 text-xs text-subtle">Signed in as {me.user.email}</p>
        </div>
        {step === "password_change_required" ? (
          <PasswordChangeForm onDone={refresh} submitLabel="Set password and continue" />
        ) : (
          <MfaEnrollment onDone={refresh} requirePassword={me.user.auth_source === "local"} />
        )}
        <Button variant="ghost" size="sm" onClick={signOut} className="self-center text-muted-foreground">
          <LogOut className="size-3.5" /> Sign out
        </Button>
      </div>
    </AuthLayout>
  )
}
