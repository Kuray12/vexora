"use client"

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import Link from "next/link"
import { useParams } from "next/navigation"
import { ArrowLeft, KeyRound, Loader2, LockOpen, LogOut, ShieldOff, UserCheck, UserX } from "lucide-react"
import { useState, type FormEvent, type ReactNode } from "react"
import { toast } from "sonner"

import { actionLabel, OutcomeBadge } from "@/components/admin/audit/audit-labels"
import { Field } from "@/components/auth/form-bits"
import { ConfirmDialog } from "@/components/common/confirm-dialog"
import { SecretDialog } from "@/components/common/secret-dialog"
import { PageHeader } from "@/components/layout/page-header"
import { RolePicker } from "@/components/admin/users/role-picker"
import { UserStatusBadges } from "@/components/admin/users/user-badges"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Panel } from "@/components/ui/panel"
import { EmptyState, ErrorState, LoadingState } from "@/components/ui/states"
import { api } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import { formatDateTime, formatRelative } from "@/lib/format"
import { toastError } from "@/lib/hooks"
import type { AuditEntry, Page, User } from "@/lib/types"

type Action = "reset-password" | "reset-mfa" | "unlock" | "revoke-sessions" | "disable" | "enable"

export function UserDetailView() {
  const { id } = useParams<{ id: string }>()
  const { can, me } = useAuth()
  const qc = useQueryClient()
  const manage = can("users.manage")
  const isSelf = me.user.id === id

  const user = useQuery({ queryKey: ["users", id], queryFn: () => api<User>(`/users/${id}`) })
  const [pending, setPending] = useState<Action | null>(null)
  const [tempPassword, setTempPassword] = useState<string | null>(null)

  const onUser = (u: User) => {
    qc.setQueryData(["users", id], u)
    void qc.invalidateQueries({ queryKey: ["users"], exact: false })
  }

  async function run(action: Action) {
    try {
      if (action === "reset-password") {
        const r = await api<{ temporary_password: string }>(`/users/${id}/reset-password`, { method: "POST" })
        setTempPassword(r.temporary_password)
        void qc.invalidateQueries({ queryKey: ["users", id] })
      } else if (action === "revoke-sessions") {
        const r = await api<{ count: number }>(`/users/${id}/revoke-sessions`, { method: "POST" })
        toast.success(`${r.count} session(s) revoked`)
      } else if (action === "disable" || action === "enable") {
        onUser(await api<User>(`/users/${id}/active`, { method: "PUT", body: { is_active: action === "enable" } }))
        toast.success(action === "enable" ? "User enabled" : "User disabled and signed out")
      } else {
        onUser(await api<User>(`/users/${id}/${action}`, { method: "POST" }))
        toast.success(action === "unlock" ? "Account unlocked" : "MFA reset")
      }
      void qc.invalidateQueries({ queryKey: ["audit", "user", id] })
    } catch (err) {
      toastError(err)
      throw err
    }
  }

  if (user.isPending) return <LoadingState />
  if (user.isError) return <ErrorState error={user.error} onRetry={() => void user.refetch()} />
  const u = user.data

  const confirmCopy: Record<Action, { title: string; body: ReactNode; label: string; destructive?: boolean }> = {
    "reset-password": {
      title: "Reset password",
      body: "A new temporary password is generated, all sessions are signed out, and the user must change it at next sign-in.",
      label: "Reset password",
    },
    "reset-mfa": {
      title: "Reset MFA",
      body: "The authenticator is removed and all sessions are signed out. The user can enrol again after signing in.",
      label: "Reset MFA",
      destructive: true,
    },
    unlock: { title: "Unlock account", body: "Clears the lockout and the failed sign-in counter.", label: "Unlock" },
    "revoke-sessions": {
      title: "Sign out everywhere",
      body: "All active sessions of this user are revoked immediately.",
      label: "Revoke sessions",
      destructive: true,
    },
    disable: {
      title: "Disable user",
      body: "The user can no longer sign in and all sessions are revoked. History and attribution are preserved.",
      label: "Disable",
      destructive: true,
    },
    enable: { title: "Enable user", body: "The user can sign in again.", label: "Enable" },
  }

  return (
    <>
      <Button variant="ghost" size="sm" asChild className="mb-3 -ml-2 text-muted-foreground">
        <Link href="/admin/users"><ArrowLeft className="size-3.5" /> Users</Link>
      </Button>
      <PageHeader title={u.full_name} description={u.email} meta={<UserStatusBadges user={u} />} />

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_minmax(0,380px)]">
        <div className="flex flex-col gap-5">
          {/* Keyed by server values so the form re-initialises after a save. */}
          <ProfilePanel key={`${u.full_name}|${u.email}`} user={u} editable={manage} onSaved={onUser} />
          <RolesPanel key={u.roles.map((r) => r.id).sort().join()} user={u} editable={manage && !isSelf} isSelf={isSelf} onSaved={onUser} />
          {can("audit.read") && <UserActivity userId={u.id} />}
        </div>

        <div className="flex flex-col gap-5">
          <Panel title="Account security">
            <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 text-[13px]">
              <dt className="text-muted-foreground">Authentication</dt><dd>{u.auth_source === "local" ? "Local account" : u.auth_source}</dd>
              <dt className="text-muted-foreground">MFA</dt><dd>{u.mfa_enabled ? "Enabled (TOTP)" : "Not enrolled"}</dd>
              <dt className="text-muted-foreground">Last sign-in</dt>
              <dd title={formatDateTime(u.last_login_at)}>{u.last_login_at ? formatRelative(u.last_login_at) : "Never"}</dd>
              <dt className="text-muted-foreground">Locked until</dt><dd>{u.is_locked ? formatDateTime(u.locked_until) : "—"}</dd>
              <dt className="text-muted-foreground">Created</dt><dd>{formatDateTime(u.created_at)}</dd>
              <dt className="text-muted-foreground">User ID</dt><dd className="truncate font-mono text-[11px]">{u.id}</dd>
            </dl>
          </Panel>

          {manage && (
            <Panel title="Administrative actions" description="Each action is recorded in the audit log">
              <div className="flex flex-col gap-2">
                {isSelf && (
                  <p className="rounded-md border bg-muted/60 px-3 py-2 text-xs text-muted-foreground">
                    This is your own account. Use <Link href="/account" className="text-primary hover:underline">Account &amp; security</Link> for
                    password and MFA changes.
                  </p>
                )}
                {!isSelf && (
                  <ActionButton icon={<KeyRound />} onClick={() => setPending("reset-password")}>Reset password</ActionButton>
                )}
                {!isSelf && u.mfa_enabled && (
                  <ActionButton icon={<ShieldOff />} onClick={() => setPending("reset-mfa")}>Reset MFA</ActionButton>
                )}
                {u.is_locked && <ActionButton icon={<LockOpen />} onClick={() => setPending("unlock")}>Unlock account</ActionButton>}
                <ActionButton icon={<LogOut />} onClick={() => setPending("revoke-sessions")}>Sign out everywhere</ActionButton>
                {!isSelf && (u.is_active ? (
                  <ActionButton icon={<UserX />} destructive onClick={() => setPending("disable")}>Disable user</ActionButton>
                ) : (
                  <ActionButton icon={<UserCheck />} onClick={() => setPending("enable")}>Enable user</ActionButton>
                ))}
              </div>
            </Panel>
          )}
        </div>
      </div>

      {pending && (
        <ConfirmDialog
          open
          onOpenChange={(o) => !o && setPending(null)}
          title={confirmCopy[pending].title}
          description={confirmCopy[pending].body}
          confirmLabel={confirmCopy[pending].label}
          destructive={confirmCopy[pending].destructive}
          onConfirm={() => run(pending)}
        />
      )}
      <SecretDialog secret={tempPassword} title="Password reset" subject={u.email} onClose={() => setTempPassword(null)} />
    </>
  )
}

function ActionButton({ icon, children, onClick, destructive }: {
  icon: ReactNode
  children: ReactNode
  onClick: () => void
  destructive?: boolean
}) {
  return (
    <Button variant={destructive ? "destructive" : "outline"} className="justify-start [&_svg]:size-3.5" onClick={onClick}>
      {icon} {children}
    </Button>
  )
}

function ProfilePanel({ user, editable, onSaved }: { user: User; editable: boolean; onSaved: (u: User) => void }) {
  const [fullName, setFullName] = useState(user.full_name)
  const [email, setEmail] = useState(user.email)
  const dirty = fullName !== user.full_name || email !== user.email

  const save = useMutation({
    mutationFn: () => api<User>(`/users/${user.id}`, { method: "PATCH", body: { full_name: fullName, email } }),
    onSuccess: (u) => { onSaved(u); toast.success("Profile updated") },
    onError: (e) => toastError(e),
  })

  function submit(e: FormEvent) {
    e.preventDefault()
    save.mutate()
  }

  return (
    <Panel title="Profile">
      <form onSubmit={submit} className="grid gap-4 sm:grid-cols-2">
        <Field id="p-name" label="Full name">
          <Input id="p-name" value={fullName} disabled={!editable} onChange={(e) => setFullName(e.target.value)} required />
        </Field>
        <Field id="p-email" label="E-mail">
          <Input id="p-email" type="email" value={email} disabled={!editable} onChange={(e) => setEmail(e.target.value)} required />
        </Field>
        <Field id="p-username" label="Username" hint="Usernames cannot be changed.">
          <Input id="p-username" value={user.username} disabled className="font-mono" />
        </Field>
        {editable && (
          <div className="flex items-end justify-end sm:col-span-2">
            <Button type="submit" disabled={!dirty || save.isPending}>
              {save.isPending && <Loader2 className="size-4 animate-spin" />} Save profile
            </Button>
          </div>
        )}
      </form>
    </Panel>
  )
}

function RolesPanel({ user, editable, isSelf, onSaved }: {
  user: User
  editable: boolean
  isSelf: boolean
  onSaved: (u: User) => void
}) {
  const [ids, setIds] = useState<string[]>(() => user.roles.map((r) => r.id))
  const initialKey = user.roles.map((r) => r.id).sort().join()
  const dirty = ids.slice().sort().join() !== initialKey

  const save = useMutation({
    mutationFn: () => api<User>(`/users/${user.id}/roles`, { method: "PUT", body: { role_ids: ids } }),
    onSuccess: (u) => { onSaved(u); toast.success("Roles updated") },
    onError: (e) => toastError(e),
  })

  return (
    <Panel
      title="Roles"
      description={isSelf ? "You cannot change your own roles." : "Changes apply to existing sessions immediately."}
      actions={editable && (
        <Button size="sm" disabled={!dirty || save.isPending} onClick={() => save.mutate()}>
          {save.isPending && <Loader2 className="size-3.5 animate-spin" />} Save roles
        </Button>
      )}
    >
      <RolePicker value={ids} onChange={setIds} disabled={!editable} />
    </Panel>
  )
}

function UserActivity({ userId }: { userId: string }) {
  const q = useQuery({
    queryKey: ["audit", "user", userId],
    queryFn: () => api<Page<AuditEntry>>("/audit/logs", { query: { resource_id: userId, page_size: 10 } }),
  })
  return (
    <Panel
      title="Recent account activity"
      bodyClassName="p-0"
      actions={<Button variant="ghost" size="sm" asChild><Link href={`/admin/audit?resource_id=${userId}`}>View all</Link></Button>}
    >
      {q.isPending ? <LoadingState /> : q.isError ? <ErrorState error={q.error} /> : q.data.items.length === 0 ? (
        <EmptyState title="No recorded activity" />
      ) : (
        <ul className="divide-y">
          {q.data.items.map((a) => (
            <li key={a.id} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-4 py-2 text-[13px]">
              <OutcomeBadge outcome={a.outcome} />
              <span>{actionLabel(a.action)}</span>
              <span className="truncate text-xs text-muted-foreground">by {a.actor_label ?? "system"}</span>
              <time className="ml-auto text-xs text-subtle" title={formatDateTime(a.occurred_at)}>{formatRelative(a.occurred_at)}</time>
            </li>
          ))}
        </ul>
      )}
    </Panel>
  )
}
