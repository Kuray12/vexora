"use client"

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Loader2, Monitor, ShieldCheck } from "lucide-react"
import { useState, type FormEvent } from "react"
import { toast } from "sonner"

import { CodeInput, Field, FormError } from "@/components/auth/form-bits"
import { MfaEnrollment } from "@/components/auth/mfa-enrollment"
import { PasswordChangeForm } from "@/components/auth/password-change-form"
import { RecoveryCodesList } from "@/components/auth/recovery-codes"
import { PageHeader } from "@/components/layout/page-header"
import { RoleChips } from "@/components/admin/users/user-badges"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Panel } from "@/components/ui/panel"
import { ErrorState, LoadingState } from "@/components/ui/states"
import { api, errorLines } from "@/lib/api"
import { ME_KEY, useAuth } from "@/lib/auth"
import { describeUserAgent, formatDateTime, formatRelative } from "@/lib/format"
import { toastError } from "@/lib/hooks"
import type { SessionEntry } from "@/lib/types"

export function AccountView() {
  const { me, refresh } = useAuth()
  const u = me.user
  return (
    <>
      <PageHeader title="Account & security" description="Your profile, credentials and active sessions." />
      <div className="grid gap-5 xl:grid-cols-2">
        <Panel title="Profile" description="Profile details are managed by your administrator">
          <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 text-[13px]">
            <dt className="text-muted-foreground">Name</dt><dd>{u.full_name}</dd>
            <dt className="text-muted-foreground">E-mail</dt><dd>{u.email}</dd>
            <dt className="text-muted-foreground">Username</dt><dd className="font-mono text-xs">{u.username}</dd>
            <dt className="text-muted-foreground">Roles</dt><dd><RoleChips user={u} /></dd>
            <dt className="text-muted-foreground">Session expires</dt><dd>{formatDateTime(me.session.expires_at)}</dd>
          </dl>
        </Panel>

        <Panel title="Multi-factor authentication"
          actions={u.mfa_enabled ? <Badge variant="success"><ShieldCheck /> Enabled</Badge> : <Badge variant="warning">Not enrolled</Badge>}>
          {u.mfa_enabled ? (
            <div className="flex flex-col gap-5">
              <RecoveryCodes local={u.auth_source === "local"} />
              <DisableMfa onDone={refresh} />
            </div>
          ) : <MfaEnrollment onDone={refresh} requirePassword={u.auth_source === "local"} />}
        </Panel>

        {u.auth_source === "local" ? (
          <Panel title="Change password">
            <div className="max-w-sm">
              <PasswordChangeForm onDone={async () => { toast.success("Password changed"); await refresh() }} />
            </div>
          </Panel>
        ) : (
          <Panel title="Password">
            <p className="text-sm text-muted-foreground">You sign in with single sign-on. Change your password at your identity provider.</p>
          </Panel>
        )}

        <SessionsPanel />
      </div>
    </>
  )
}

function RecoveryCodes({ local }: { local: boolean }) {
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ["auth", "recovery-codes"], queryFn: () => api<{ remaining: number }>("/auth/mfa/recovery-codes") })
  const [open, setOpen] = useState(false)
  const [password, setPassword] = useState("")
  const [code, setCode] = useState("")
  const [errors, setErrors] = useState<string[] | null>(null)
  const [busy, setBusy] = useState(false)
  const [codes, setCodes] = useState<string[] | null>(null)

  async function submit(e: FormEvent) {
    e.preventDefault()
    setBusy(true)
    setErrors(null)
    try {
      const r = await api<{ codes: string[] }>("/auth/mfa/recovery-codes", {
        method: "POST",
        body: { code: code.replace(/\s/g, ""), ...(local ? { password } : {}) },
      })
      setCodes(r.codes)
      setOpen(false)
      setPassword("")
      setCode("")
      void qc.invalidateQueries({ queryKey: ["auth", "recovery-codes"] })
    } catch (err) {
      setErrors(errorLines(err))
    } finally {
      setBusy(false)
    }
  }

  if (codes) return <RecoveryCodesList codes={codes} onDone={() => setCodes(null)} doneLabel="Done" />
  const remaining = q.data?.remaining
  return (
    <div className="flex flex-col gap-3" data-testid="recovery-status">
      <div className="flex items-center justify-between gap-3">
        <p className="text-sm">
          Recovery codes:{" "}
          {remaining === undefined ? "…" : (
            <Badge variant={remaining <= 2 ? "warning" : "outline"}>{remaining} unused</Badge>
          )}
        </p>
        {!open && <Button variant="outline" size="sm" onClick={() => setOpen(true)}>Generate new codes…</Button>}
      </div>
      {remaining !== undefined && remaining <= 2 && !open && (
        <p className="text-xs text-muted-foreground">Few codes left: generate new ones and store them safely.</p>
      )}
      {open && (
        <form onSubmit={submit} className="flex max-w-sm flex-col gap-4">
          <p className="text-xs text-muted-foreground">
            {local
              ? "New codes replace all existing ones. Confirm with your password and a current authenticator code."
              : "New codes replace all existing ones. Confirm with a current authenticator code or an unused recovery code."}
          </p>
          {local && (
            <Field id="rc-pw" label="Password">
              <Input id="rc-pw" type="password" autoComplete="current-password" required value={password}
                onChange={(e) => setPassword(e.target.value)} />
            </Field>
          )}
          <Field id="rc-code" label="Verification code">
            {local ? (
              <CodeInput id="rc-code" required value={code} onChange={(e) => setCode(e.target.value)} />
            ) : (
              <Input id="rc-code" required autoComplete="one-time-code" placeholder="123456 or XXXXX-XXXXX" maxLength={13}
                className="font-mono" value={code} onChange={(e) => setCode(e.target.value)} />
            )}
          </Field>
          <FormError lines={errors} />
          <div className="flex gap-2">
            <Button type="button" variant="outline" onClick={() => setOpen(false)}>Cancel</Button>
            <Button type="submit" disabled={busy}>{busy && <Loader2 className="size-4 animate-spin" />} Generate</Button>
          </div>
        </form>
      )}
    </div>
  )
}

function DisableMfa({ onDone }: { onDone: () => Promise<void> }) {
  const [open, setOpen] = useState(false)
  const [password, setPassword] = useState("")
  const [code, setCode] = useState("")
  const [errors, setErrors] = useState<string[] | null>(null)
  const [busy, setBusy] = useState(false)

  async function submit(e: FormEvent) {
    e.preventDefault()
    setBusy(true)
    setErrors(null)
    try {
      await api("/auth/mfa/disable", { method: "POST", body: { password, code: code.replace(/\s/g, "") } })
      toast.success("MFA disabled")
      await onDone()
    } catch (err) {
      setErrors(errorLines(err))
    } finally {
      setBusy(false)
    }
  }

  if (!open) {
    return (
      <div className="flex flex-col gap-3">
        <p className="text-sm text-muted-foreground">Sign-in requires a code from your authenticator app.</p>
        <Button variant="outline" className="self-start" onClick={() => setOpen(true)}>Disable MFA…</Button>
      </div>
    )
  }
  return (
    <form onSubmit={submit} className="flex max-w-sm flex-col gap-4">
      <p className="text-xs text-muted-foreground">Confirm with your password and a current code (or a recovery code).</p>
      <Field id="dmfa-pw" label="Password">
        <Input id="dmfa-pw" type="password" autoComplete="current-password" required value={password}
          onChange={(e) => setPassword(e.target.value)} />
      </Field>
      <Field id="dmfa-code" label="Verification code">
        <Input id="dmfa-code" required autoComplete="one-time-code" placeholder="123456 or XXXXX-XXXXX" maxLength={13}
          className="font-mono" value={code} onChange={(e) => setCode(e.target.value)} />
      </Field>
      <FormError lines={errors} />
      <div className="flex gap-2">
        <Button type="button" variant="outline" onClick={() => setOpen(false)}>Cancel</Button>
        <Button type="submit" variant="destructive" disabled={busy}>
          {busy && <Loader2 className="size-4 animate-spin" />} Disable MFA
        </Button>
      </div>
    </form>
  )
}

function SessionsPanel() {
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ["auth", "sessions"], queryFn: () => api<SessionEntry[]>("/auth/sessions") })
  const revoke = useMutation({
    mutationFn: (id: string) => api(`/auth/sessions/${id}`, { method: "DELETE" }),
    onSuccess: () => {
      toast.success("Session revoked")
      void qc.invalidateQueries({ queryKey: ["auth", "sessions"] })
      void qc.invalidateQueries({ queryKey: ME_KEY })
    },
    onError: (e) => toastError(e),
  })

  return (
    <Panel title="Active sessions" description="Revoke any session you do not recognise" bodyClassName="p-0">
      {q.isPending ? <LoadingState /> : q.isError ? <ErrorState error={q.error} /> : (
        <ul className="divide-y">
          {q.data.map((s) => (
            <li key={s.id} className="flex items-center gap-3 px-4 py-3">
              <Monitor className="size-4 shrink-0 text-muted-foreground" aria-hidden />
              <div className="min-w-0 flex-1">
                <p className="flex items-center gap-2 text-[13px]">
                  {describeUserAgent(s.user_agent)}
                  {s.current && <Badge variant="success">This session</Badge>}
                </p>
                <p className="truncate text-[11px] text-muted-foreground">
                  <span className="font-mono">{s.ip_address ?? "unknown IP"}</span> · signed in {formatRelative(s.created_at)} · last active{" "}
                  {formatRelative(s.last_seen_at)}
                </p>
              </div>
              {!s.current && (
                <Button variant="ghost" size="sm" disabled={revoke.isPending} onClick={() => revoke.mutate(s.id)}>Revoke</Button>
              )}
            </li>
          ))}
        </ul>
      )}
    </Panel>
  )
}
