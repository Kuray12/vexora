"use client"

import { OPEN_KEY } from "@/components/layout/sidebar"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import { useRouter } from "next/navigation"
import { ArrowLeft, Eye, EyeOff, Info, KeyRound, Loader2, Mail, ShieldCheck } from "lucide-react"
import { useState, useSyncExternalStore, type FormEvent } from "react"

import { AuthLayout } from "@/components/auth/auth-layout"
import { CodeInput, Field, FormError } from "@/components/auth/form-bits"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { api, ApiError, errorLines } from "@/lib/api"
import type { Providers } from "@/lib/types"

/**
 * Only allow same-origin paths as post-login destinations. The value is resolved with the URL
 * parser (which drops tabs/newlines and treats "\\" like "/"), so tricks such as "/%09/evil.com"
 * or "/\\evil.com" that a prefix check misses end up on another origin and are refused.
 */
export function safeNext(next: string | null, origin: string): string {
  if (!next || !next.startsWith("/")) return "/dashboard"
  try {
    const u = new URL(next, origin)
    return u.origin === origin ? `${u.pathname}${u.search}${u.hash}` : "/dashboard"
  } catch {
    return "/dashboard"
  }
}

function nextFromLocation(): string {
  if (typeof window === "undefined") return "/dashboard"
  return safeNext(new URLSearchParams(window.location.search).get("next"), window.location.origin)
}

const SSO_ERRORS: Record<string, string> = {
  unavailable: "Single sign-on is not available right now. Try again or sign in with your VEXORA password.",
  invalid: "Single sign-on could not be completed. Start again; if it keeps failing, tell your administrator.",
  denied: "Sign-in was cancelled at the identity provider.",
  no_account: "There is no VEXORA account for you yet. Ask your administrator to create one.",
  local_account: "A VEXORA account with your e-mail already exists. Sign in with its password, or ask your administrator to link it to single sign-on.",
  domain: "Your e-mail domain is not allowed to sign in with this provider.",
  disabled: "Your VEXORA account is disabled.",
  no_role: "Your groups at the identity provider do not grant any VEXORA role. Ask your administrator.",
}

const noSubscribe = () => () => {}

/** A query parameter of the page URL; null while server-rendering (no hydration mismatch). */
function useUrlParam(name: string): string | null {
  return useSyncExternalStore(
    noSubscribe,
    () => new URLSearchParams(window.location.search).get(name),
    () => null,
  )
}

export function LoginFlow() {
  // after single sign-on the API sends ?mfa=1 when the VEXORA MFA code is still needed
  const mfaParam = useUrlParam("mfa")
  const [chosen, setStep] = useState<"credentials" | "mfa" | null>(null)
  const step = chosen ?? (mfaParam === "1" ? "mfa" : "credentials")
  const router = useRouter()
  const qc = useQueryClient()

  const finish = () => {
    qc.clear()
    // every sign-in starts with the default sidebar (Overview and SOC Operations open)
    try { localStorage.removeItem(OPEN_KEY) } catch { /* storage unavailable */ }
    router.replace(nextFromLocation())
  }

  return (
    <AuthLayout>
      {step === "credentials" ? (
        <CredentialsStep onMfa={() => setStep("mfa")} onDone={finish} />
      ) : (
        <MfaStep onBack={() => setStep("credentials")} onDone={finish} />
      )}
    </AuthLayout>
  )
}

function CredentialsStep({ onMfa, onDone }: { onMfa: () => void; onDone: () => void }) {
  const [identifier, setIdentifier] = useState("")
  const [password, setPassword] = useState("")
  const [remember, setRemember] = useState(false)
  const [show, setShow] = useState(false)
  const [busy, setBusy] = useState(false)
  const [errors, setErrors] = useState<string[] | null>(null)
  const [helpOpen, setHelpOpen] = useState(false)

  const providers = useQuery({ queryKey: ["auth", "providers"], queryFn: () => api<Providers>("/auth/providers") })
  const ssoCode = useUrlParam("sso_error")
  const ssoError = ssoCode ? (SSO_ERRORS[ssoCode] ?? SSO_ERRORS.invalid) : null

  async function submit(e: FormEvent) {
    e.preventDefault()
    if (!identifier.trim() || !password) {
      setErrors(["Enter your email or username and your password."])
      return
    }
    setBusy(true)
    setErrors(null)
    try {
      const r = await api<{ status: "authenticated" | "mfa_required" }>("/auth/login", {
        method: "POST",
        body: { identifier, password, remember_me: remember },
      })
      setPassword("")
      if (r.status === "mfa_required") onMfa()
      else onDone()
    } catch (err) {
      setErrors(err instanceof ApiError && err.status === 0 ? [err.message] : errorLines(err))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="flex flex-col gap-6">
      <div className="text-center">
        <h2 className="text-xl font-semibold tracking-tight">Sign in</h2>
        <p className="mt-1 text-sm text-muted-foreground">Use your VEXORA account to continue.</p>
      </div>

      <form onSubmit={submit} className="flex flex-col gap-4" noValidate>
        <Field id="identifier" label="Email or username">
          <Input id="identifier" name="username" autoComplete="username" autoFocus required className="h-10 bg-background"
            value={identifier} onChange={(e) => setIdentifier(e.target.value)} />
        </Field>
        <Field id="password" label="Password">
          <div className="relative">
            <Input id="password" name="password" type={show ? "text" : "password"} autoComplete="current-password"
              required className="h-10 bg-background pr-10" value={password} onChange={(e) => setPassword(e.target.value)} />
            <button type="button" onClick={() => setShow((s) => !s)}
              aria-label={show ? "Hide password" : "Show password"}
              className="absolute inset-y-0 right-0 flex w-10 items-center justify-center text-muted-foreground hover:text-foreground">
              {show ? <EyeOff className="size-4" /> : <Eye className="size-4" />}
            </button>
          </div>
        </Field>
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Checkbox id="remember" checked={remember} onCheckedChange={(v) => setRemember(v === true)} />
            <Label htmlFor="remember" className="text-xs font-normal text-muted-foreground">Remember me</Label>
          </div>
          <button type="button" onClick={() => setHelpOpen((o) => !o)} aria-expanded={helpOpen}
            className="text-xs text-primary hover:underline">
            Forgot password?
          </button>
        </div>
        {helpOpen && (providers.data?.self_service_password_reset ? (
          <ForgotPassword initial={identifier} />
        ) : (
          <div className="flex gap-2 rounded-md border bg-muted/60 px-3 py-2 text-xs leading-relaxed text-muted-foreground">
            <Info className="mt-0.5 size-3.5 shrink-0" aria-hidden />
            <p>
              Self-service password reset is not configured for this installation. Ask your VEXORA
              administrator to issue a temporary password; you will be asked to change it at your
              next sign-in.
            </p>
          </div>
        ))}
        <FormError lines={errors} />
        <Button type="submit" disabled={busy} className="h-10 font-semibold shadow-sm">
          {busy && <Loader2 className="size-4 animate-spin" />} Sign in
        </Button>
      </form>

      {ssoError && <FormError lines={[ssoError]} />}
      {(providers.data?.sso.length ?? 0) > 0 && (
        <div className="flex flex-col gap-2" data-testid="sso-buttons">
          <div className="flex items-center gap-3 text-[11px] uppercase tracking-wide text-subtle">
            <span className="h-px flex-1 bg-border" /> or <span className="h-px flex-1 bg-border" />
          </div>
          {providers.data?.sso.map((p) => (
            <Button key={p.key} asChild variant="outline" className="h-10">
              <a href={`/api/v1/auth/sso/${encodeURIComponent(p.key)}/start?next=${encodeURIComponent(nextFromLocation())}`}>
                <KeyRound className="size-4" /> Sign in with {p.display_name}
              </a>
            </Button>
          ))}
        </div>
      )}

      <p className="border-t pt-4 text-[11px] leading-relaxed text-subtle">
        Accounts are provisioned by your administrator. Repeated failed sign-ins temporarily lock the account.
      </p>
    </div>
  )
}

/** E-mail reset request. The answer is the same whether or not the account exists. */
function ForgotPassword({ initial }: { initial: string }) {
  const [identifier, setIdentifier] = useState(initial)
  const [busy, setBusy] = useState(false)
  const [done, setDone] = useState<string | null>(null)
  const [errors, setErrors] = useState<string[] | null>(null)

  async function send() {
    if (!identifier.trim()) {
      setErrors(["Enter your email or username."])
      return
    }
    setBusy(true)
    setErrors(null)
    try {
      const r = await api<{ status: string }>("/auth/password/forgot", { method: "POST", body: { identifier } })
      setDone(r.status)
    } catch (err) {
      setErrors(errorLines(err))
    } finally {
      setBusy(false)
    }
  }

  if (done) {
    return (
      <div role="status" className="flex gap-2 rounded-md border bg-muted/60 px-3 py-2 text-xs leading-relaxed text-muted-foreground">
        <Mail className="mt-0.5 size-3.5 shrink-0" aria-hidden />
        <p>{done} The link is valid for 30 minutes. Check your spam folder if nothing arrives.</p>
      </div>
    )
  }
  return (
    <div className="flex flex-col gap-2 rounded-md border bg-muted/60 px-3 py-3" data-testid="forgot-password">
      <p className="text-xs text-muted-foreground">We will e-mail you a link to choose a new password.</p>
      <div className="flex gap-2">
        <Input aria-label="Email or username for password reset" className="h-9 bg-background" value={identifier}
          onChange={(e) => setIdentifier(e.target.value)}
          onKeyDown={(e) => { if (e.key === "Enter") { e.preventDefault(); void send() } }} />
        <Button type="button" variant="outline" className="h-9" disabled={busy} onClick={() => void send()}>
          {busy && <Loader2 className="size-4 animate-spin" />} Send link
        </Button>
      </div>
      <FormError lines={errors} />
    </div>
  )
}

function MfaStep({ onBack, onDone }: { onBack: () => void; onDone: () => void }) {
  const [code, setCode] = useState("")
  const [recovery, setRecovery] = useState(false)
  const [busy, setBusy] = useState(false)
  const [errors, setErrors] = useState<string[] | null>(null)

  async function submit(e: FormEvent) {
    e.preventDefault()
    setBusy(true)
    setErrors(null)
    try {
      await api("/auth/mfa/verify", { method: "POST", body: { code: code.replace(/\s/g, "") } })
      onDone()
    } catch (err) {
      if (err instanceof ApiError && err.code === "session_expired") {
        setErrors(["Too many attempts or the sign-in expired. Sign in again."])
      } else {
        setErrors(errorLines(err))
      }
      setCode("")
    } finally {
      setBusy(false)
    }
  }

  async function back() {
    try {
      await api("/auth/logout", { method: "POST" })
    } catch {
      // pending session may already be revoked
    }
    onBack()
  }

  return (
    <div className="flex flex-col gap-6">
      <div>
        <div className="mb-3 flex size-9 items-center justify-center rounded-md border bg-muted">
          <ShieldCheck className="size-4 text-primary" aria-hidden />
        </div>
        <h2 className="text-xl font-semibold tracking-tight">Verify it&apos;s you</h2>
        <p className="mt-1 text-sm text-muted-foreground">
          {recovery ? "Enter one of your recovery codes. Each code works once." : "Enter the 6-digit code from your authenticator app."}
        </p>
      </div>
      <form onSubmit={submit} className="flex flex-col gap-4">
        {recovery ? (
          <Field id="mfa-recovery" label="Recovery code">
            <Input id="mfa-recovery" autoFocus required autoComplete="off" spellCheck={false} placeholder="XXXXX-XXXXX"
              maxLength={13} className="h-10 text-center font-mono text-lg uppercase tracking-[0.2em]"
              value={code} onChange={(e) => setCode(e.target.value)} />
          </Field>
        ) : (
          <Field id="mfa-code" label="Verification code">
            <CodeInput id="mfa-code" autoFocus required value={code} onChange={(e) => setCode(e.target.value)} />
          </Field>
        )}
        <FormError lines={errors} />
        <Button type="submit" disabled={busy || code.replace(/[\s-]/g, "").length < (recovery ? 10 : 6)} className="h-10 font-semibold shadow-sm">
          {busy && <Loader2 className="size-4 animate-spin" />} Verify
        </Button>
        <button type="button" onClick={() => { setRecovery((v) => !v); setCode(""); setErrors(null) }}
          className="text-xs text-primary hover:underline">
          {recovery ? "Use the authenticator app instead" : "Lost your authenticator? Use a recovery code"}
        </button>
        <button type="button" onClick={back} className="flex items-center justify-center gap-1.5 text-xs text-muted-foreground hover:text-foreground">
          <ArrowLeft className="size-3.5" /> Use a different account
        </button>
      </form>
    </div>
  )
}
