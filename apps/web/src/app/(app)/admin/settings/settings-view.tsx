"use client"

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Loader2 } from "lucide-react"
import { useState, type FormEvent } from "react"
import { toast } from "sonner"

import { Field } from "@/components/auth/form-bits"
import { ConfirmDialog } from "@/components/common/confirm-dialog"
import { PageHeader } from "@/components/layout/page-header"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Panel } from "@/components/ui/panel"
import { ErrorState, LoadingState } from "@/components/ui/states"
import { Switch } from "@/components/ui/switch"
import { api } from "@/lib/api"
import { ME_KEY, useAuth } from "@/lib/auth"
import { toastError } from "@/lib/hooks"
import type { PlatformSettings, Providers, RetentionSettings, SecuritySettings } from "@/lib/types"

import { RetentionArchive } from "./retention-archive"
import { SlaPanel } from "./sla-panel"

const SECURITY_FIELDS: { key: keyof SecuritySettings; label: string; unit: string; min: number; max: number; hint: string }[] = [
  { key: "session_idle_minutes", label: "Idle session timeout", unit: "minutes", min: 5, max: 1440, hint: "Sessions without activity expire after this period." },
  { key: "session_absolute_hours", label: "Maximum session lifetime", unit: "hours", min: 1, max: 72, hint: "Absolute lifetime without “Remember me”." },
  { key: "remember_me_days", label: "“Remember me” lifetime", unit: "days", min: 1, max: 30, hint: "Idle timeout still applies." },
  { key: "lockout_threshold", label: "Lockout threshold", unit: "failed attempts", min: 3, max: 20, hint: "Consecutive failures before the account locks." },
  { key: "lockout_minutes", label: "Lockout duration", unit: "minutes", min: 1, max: 1440, hint: "Administrators can unlock earlier." },
  { key: "password_min_length", label: "Minimum password length", unit: "characters", min: 12, max: 128, hint: "Applies to new passwords." },
]

export function SettingsView() {
  const q = useQuery({ queryKey: ["settings"], queryFn: () => api<PlatformSettings>("/settings") })
  if (q.isError) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />
  if (q.isPending) return <LoadingState />
  // Keyed by the stored values so the form re-initialises after each save.
  return <SettingsForm key={JSON.stringify(q.data)} data={q.data} />
}

function SettingsForm({ data }: { data: PlatformSettings }) {
  const { can } = useAuth()
  const editable = can("settings.manage")
  const qc = useQueryClient()

  const [orgName, setOrgName] = useState(data.organization.name)
  const [sec, setSec] = useState<SecuritySettings>(data.security)
  const [confirmMfa, setConfirmMfa] = useState(false)

  const save = useMutation({
    mutationFn: (body: object) => api<PlatformSettings>("/settings", { method: "PATCH", body }),
    onSuccess: (s) => {
      qc.setQueryData(["settings"], s)
      void qc.invalidateQueries({ queryKey: ME_KEY })
      toast.success("Settings saved")
    },
    onError: (e) => toastError(e),
  })

  const secDirty = SECURITY_FIELDS.some((f) => sec[f.key] !== data.security[f.key])

  function saveSecurity(e: FormEvent) {
    e.preventDefault()
    const patch: Partial<SecuritySettings> = {}
    for (const f of SECURITY_FIELDS) {
      if (sec[f.key] !== data.security[f.key]) (patch as Record<string, unknown>)[f.key] = sec[f.key]
    }
    save.mutate({ security: patch })
  }

  return (
    <>
      <PageHeader
        title="General Settings"
        description={editable ? "Changes take effect immediately and are recorded in the audit log with before/after values." : "You have read-only access to these settings."}
      />
      <div className="grid gap-5 xl:grid-cols-2">
        <Panel title="Organisation" description="This installation serves a single organisation">
          <form className="flex flex-col gap-4" onSubmit={(e) => { e.preventDefault(); save.mutate({ organization: { name: orgName } }) }}>
            <Field id="org-name" label="Organisation name" hint="Shown in the navigation and on reports.">
              <Input id="org-name" maxLength={200} value={orgName} disabled={!editable} onChange={(e) => setOrgName(e.target.value)} />
            </Field>
            {editable && (
              <Button type="submit" className="self-end" disabled={save.isPending || orgName === data.organization.name}>
                {save.isPending && <Loader2 className="size-4 animate-spin" />} Save
              </Button>
            )}
          </form>
        </Panel>

        <Panel title="Multi-factor authentication">
          <div className="flex items-start justify-between gap-4">
            <div>
              <p className="text-[13px] font-medium">Require MFA for all users</p>
              <p className="mt-0.5 text-xs text-muted-foreground">
                Users without an enrolled authenticator must enrol before they can use the platform.
              </p>
            </div>
            <Switch checked={sec.mfa_required} disabled={!editable || save.isPending} aria-label="Require MFA for all users"
              onCheckedChange={(v) => (v ? setConfirmMfa(true) : save.mutate({ security: { mfa_required: false } }))} />
          </div>
        </Panel>

        <PasswordResetPanel enabled={sec.self_service_password_reset} editable={editable} saving={save.isPending}
          channelId={(data.security as SecuritySettings & { account_mail_channel_id?: string | null }).account_mail_channel_id ?? null}
          onChange={(v) => save.mutate({ security: { self_service_password_reset: v } })}
          onChannel={(id) => save.mutate({ security: { account_mail_channel_id: id ?? "" } })} />

        <SlaPanel data={data.sla} editable={editable} saving={save.isPending} onSave={(p) => save.mutate({ sla: p })} />

        <RetentionPanel data={data} editable={editable} onSave={(r) => save.mutate({ retention: r })} saving={save.isPending} />

        <Panel title="Sessions & sign-in policy" className="xl:col-span-2">
          <form onSubmit={saveSecurity} className="flex flex-col gap-4">
            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
              {SECURITY_FIELDS.map((f) => (
                <Field key={f.key} id={`sec-${f.key}`} label={`${f.label} (${f.unit})`} hint={`${f.hint} Range ${f.min}–${f.max}.`}>
                  <Input id={`sec-${f.key}`} type="number" min={f.min} max={f.max} required disabled={!editable}
                    value={String(sec[f.key])}
                    onChange={(e) => setSec({ ...sec, [f.key]: e.target.value === "" ? 0 : Number(e.target.value) })} />
                </Field>
              ))}
            </div>
            {editable && (
              <div className="flex justify-end gap-2">
                <Button type="button" variant="outline" disabled={!secDirty || save.isPending} onClick={() => setSec(data.security)}>Discard</Button>
                <Button type="submit" disabled={!secDirty || save.isPending}>
                  {save.isPending && <Loader2 className="size-4 animate-spin" />} Save policy
                </Button>
              </div>
            )}
          </form>
        </Panel>
      </div>

      <ConfirmDialog
        open={confirmMfa}
        onOpenChange={setConfirmMfa}
        title="Require MFA for all users?"
        description="Every user without an authenticator, including you if you have not enrolled, will be asked to enrol at their next request before continuing."
        confirmLabel="Require MFA"
        onConfirm={async () => { await save.mutateAsync({ security: { mfa_required: true } }) }}
      />
    </>
  )
}

type RetentionDays = Exclude<keyof RetentionSettings, "archive_to_storage" | "archive_days">

// Recommended periods (the defaults of a new installation; mirrors RETENTION_RECOMMENDED in the API).
const RETENTION_FIELDS: { key: RetentionDays; label: string; min: number; recommended: number; hint: string }[] = [
  { key: "audit_days", label: "Audit log", min: 90, recommended: 365, hint: "12 months (PCI DSS, common ISO 27001 practice). The hash chain stays verifiable after purging; minimum 90 days, also enforced by the database." },
  { key: "closed_alert_days", label: "Resolved / false-positive alerts", min: 30, recommended: 180, hint: "Enough for trend and recurrence review. Alerts linked to an investigation, incident or response action are always kept." },
  { key: "copilot_days", label: "AI Copilot conversations", min: 7, recommended: 90, hint: "Measured from the last message." },
  { key: "hunt_run_days", label: "Threat hunting results", min: 7, recommended: 90, hint: "Saved hunts are kept; only past run results are removed." },
  { key: "case_days", label: "Concluded / closed cases", min: 90, recommended: 365, hint: "With their activity and AI analyses. A case linked to an incident is kept as long as the incident. Its alerts still open are closed with its verdict, then follow the alert period." },
  { key: "incident_days", label: "Closed incidents", min: 180, recommended: 730, hint: "Only with the archive below switched on: never deleted without a copy. Incidents with evidence are always kept (evidence is immutable)." },
  { key: "response_action_days", label: "Finished response actions", min: 180, recommended: 730, hint: "Kept while their incident exists or an automatic unblock is still due." },
  { key: "operational_days", label: "Operational logs", min: 30, recommended: 90, hint: "Connector syncs, AI calls, orchestrator, playbook and skill runs, notification deliveries, schedule runs and detection matches." },
]

interface MailChannel { id: string; kind: string; name: string; enabled: boolean }

function PasswordResetPanel({ enabled, editable, saving, channelId, onChange, onChannel }: {
  enabled: boolean
  editable: boolean
  saving: boolean
  channelId: string | null
  onChange: (v: boolean) => void
  onChannel: (id: string | null) => void
}) {
  // the sign-in page offers it only when the mail channel and public URL are configured too
  const providers = useQuery({ queryKey: ["auth", "providers"], queryFn: () => api<Providers>("/auth/providers") })
  // Reset mail goes only through the channel pinned here, never one picked automatically.
  const channels = useQuery({
    queryKey: ["notifications"],
    queryFn: () => api<{ channels: MailChannel[] }>("/notifications"),
  })
  const mail = (channels.data?.channels ?? []).filter((c) => c.kind === "email")
  const missing = enabled && providers.data && !providers.data.self_service_password_reset
  return (
    <Panel title="Self-service password reset">
      <div className="flex items-start justify-between gap-4">
        <div>
          <p className="text-[13px] font-medium">Allow password reset by e-mail</p>
          <p className="mt-0.5 text-xs text-muted-foreground">
            Local accounts can request a single-use link (valid 30 minutes) on the sign-in page.
            MFA still applies at the next sign-in. SSO accounts reset at their identity provider.
          </p>
          {missing && (
            <p className="mt-2 text-xs text-sev-medium" data-testid="reset-missing">
              Not offered yet: it needs the account e-mail channel below (enabled) and the public URL in
              Integrations → Notifications.
            </p>
          )}
        </div>
        <Switch checked={enabled} disabled={!editable || saving} aria-label="Allow password reset by e-mail"
          onCheckedChange={onChange} />
      </div>
      <div className="mt-4">
        <label htmlFor="account-mail-channel" className="text-[13px] font-medium">Account e-mail channel</label>
        <p className="mb-2 mt-0.5 text-xs text-muted-foreground">
          The e-mail notification channel whose SMTP server sends password-reset links. Its server and password can
          then only be changed by users who may change platform settings.
        </p>
        <select id="account-mail-channel" data-testid="account-mail-channel"
          className="h-9 w-full max-w-sm rounded-md border bg-background px-2 text-sm disabled:opacity-60"
          disabled={!editable || saving || channels.isPending} value={channelId ?? ""}
          onChange={(e) => onChannel(e.target.value || null)}>
          <option value="">Not set (no account e-mail)</option>
          {channelId && !mail.some((c) => c.id === channelId) && <option value={channelId}>{channels.isError ? channelId : "Missing channel"}</option>}
          {mail.map((c) => <option key={c.id} value={c.id}>{c.name}{c.enabled ? "" : " (disabled)"}</option>)}
        </select>
      </div>
    </Panel>
  )
}

function RetentionPanel({ data, editable, onSave, saving }: { data: PlatformSettings; editable: boolean; onSave: (r: Partial<RetentionSettings>) => void; saving: boolean }) {
  const [ret, setRet] = useState<RetentionSettings>(data.retention)
  const dirty = RETENTION_FIELDS.some((f) => ret[f.key] !== data.retention[f.key])
  const recommended = RETENTION_FIELDS.every((f) => ret[f.key] === f.recommended)
  return (
    <Panel title="Data retention" className="xl:col-span-2" description="Days to keep; 0 keeps forever. New installations start with the recommended periods; change them to fit your policy or regulation. Applied once a day and recorded in the audit log; incident evidence is never purged.">
      {/* The archive panel has its own forms (archive retention): it must not sit inside this form,
          or its submit bubbles here and a second, stale PATCH overwrites what it saved. */}
      <div className="flex flex-col gap-4" data-testid="retention">
        <form id="retention-form" onSubmit={(e) => {
          e.preventDefault()
          const patch: Partial<Record<RetentionDays, number>> = {}
          for (const f of RETENTION_FIELDS) if (ret[f.key] !== data.retention[f.key]) patch[f.key] = ret[f.key]
          if (Object.keys(patch).length) onSave(patch)
        }}>
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            {RETENTION_FIELDS.map((f) => (
              <Field key={f.key} id={`ret-${f.key}`} label={`${f.label} (days)`} hint={`Recommended ${f.recommended}. ${f.hint} 0 or ${f.min}–3650.`}>
                <Input id={`ret-${f.key}`} type="number" min={0} max={3650} disabled={!editable} value={String(ret[f.key])}
                  onChange={(e) => setRet({ ...ret, [f.key]: e.target.value === "" ? 0 : Number(e.target.value) })} />
              </Field>
            ))}
          </div>
        </form>
        <RetentionArchive enabled={data.retention.archive_to_storage} editable={editable} saving={saving} canDownload={editable}
          onChange={(v) => onSave({ archive_to_storage: v })} />
        {editable && (
          <div className="flex flex-wrap items-center justify-end gap-2">
            {!recommended && (
              <Button type="button" variant="ghost" className="mr-auto" disabled={saving} data-testid="retention-recommended"
                onClick={() => setRet({ ...ret, ...Object.fromEntries(RETENTION_FIELDS.map((f) => [f.key, f.recommended])) })}>
                Use recommended periods
              </Button>
            )}
            <Button type="button" variant="outline" disabled={!dirty || saving} onClick={() => setRet(data.retention)}>Discard</Button>
            <Button type="submit" form="retention-form" disabled={!dirty || saving}>Save retention</Button>
          </div>
        )}
      </div>
    </Panel>
  )
}

