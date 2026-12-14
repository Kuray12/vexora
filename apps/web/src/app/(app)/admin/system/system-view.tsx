"use client"

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { CheckCircle2, Download, Loader2, PackageOpen, RefreshCw, ShieldAlert, XCircle } from "lucide-react"
import { useState } from "react"
import { toast } from "sonner"

import { ConfirmDialog } from "@/components/common/confirm-dialog"
import { PageHeader } from "@/components/layout/page-header"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Panel } from "@/components/ui/panel"
import { ErrorState, LoadingState } from "@/components/ui/states"
import { api, apiUrl } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import { formatDateTime, formatRelative } from "@/lib/format"
import { toastError } from "@/lib/hooks"

interface Release { version: string; severity: "security" | "bugfix" | "feature"; summary: string; notes: string; released_at: string; min_upgrade_from: string; channel: string }
interface Step { at: string; step: string; ok: boolean; detail: string }
interface Job {
  id: string; version: string; from_version: string; severity: string; source: string; requested_by: string; requested_at: string
  status: { state: "queued" | "running" | "succeeded" | "failed"; steps: Step[]; error?: string; finished_at?: string }
}
interface UpdateStatus {
  current_version: string
  channel: string
  feed_configured: boolean
  trusted_keys: string[]
  updater: { installed: boolean; online: boolean; version?: string; at?: string }
  last_check: null | { checked_at: string; error?: string; next?: Release | null; latest?: Release | null; path_note?: string | null; security_pending?: boolean; rejected?: string[] }
  jobs: Job[]
  policy: { channel: string; auto_install: "off" | "security" | "all"; window_start_hour: number; window_hours: number }
}

const SEV = { security: "critical", bugfix: "warning", feature: "info" } as const

export function SystemView() {
  const { can } = useAuth()
  const manage = can("settings.manage")
  const qc = useQueryClient()
  const [confirm, setConfirm] = useState(false)
  const q = useQuery({
    queryKey: ["system", "updates"],
    queryFn: () => api<UpdateStatus>("/system/updates"),
    refetchInterval: (x) => x.state.data?.jobs.some((j) => ["queued", "running"].includes(j.status.state)) ? 3000 : 30_000,
  })
  const refresh = () => void qc.invalidateQueries({ queryKey: ["system"] })
  const check = useMutation({ mutationFn: () => api("/system/updates/check", { method: "POST" }), onSuccess: refresh, onError: (e) => toastError(e) })
  const install = useMutation({
    mutationFn: (version: string) => api("/system/updates/install", { method: "POST", body: { version } }),
    onSuccess: () => { toast.success("Update requested: the updater starts within seconds"); refresh() },
    onError: (e) => toastError(e),
  })
  const upload = useMutation({
    mutationFn: (f: File) => { const fd = new FormData(); fd.append("file", f); return api("/system/updates/bundle", { method: "POST", body: fd }) },
    onSuccess: () => { toast.success("Offline bundle verified and queued"); refresh() },
    onError: (e) => toastError(e),
  })
  const savePolicy = useMutation({
    mutationFn: (updates: object) => api("/settings", { method: "PATCH", body: { updates } }),
    onSuccess: () => { toast.success("Update policy saved"); refresh() },
    onError: (e) => toastError(e),
  })

  if (q.isPending) return <LoadingState />
  if (q.isError) return <ErrorState error={q.error} />
  const s = q.data
  const next = s.last_check?.next
  const busy = s.jobs.some((j) => ["queued", "running"].includes(j.status.state))
  return (
    <>
      <PageHeader title="System & Updates"
        description="This installation pulls signed releases from the Clarus-IT update channel (outbound HTTPS only). The updater agent installs them with a database backup, health check and automatic rollback." />
      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_380px]">
        <div className="flex flex-col gap-5">
          <Panel title="Version" actions={manage && <Button variant="outline" size="sm" disabled={check.isPending || !s.feed_configured} onClick={() => check.mutate()}>{check.isPending ? <Loader2 className="size-3.5 animate-spin" /> : <RefreshCw className="size-3.5" />} Check for updates</Button>}>
            <div className="flex flex-col gap-2 text-sm" data-testid="version-panel">
              <p>Running <span className="font-mono font-semibold">{s.current_version}</span> · channel <Badge variant="outline">{s.channel}</Badge></p>
              {!s.feed_configured && <p className="text-xs text-muted-foreground">No update feed configured. Set <span className="font-mono">VEXORA_UPDATE_FEED_URL</span> (outbound HTTPS), or use offline bundles below.</p>}
              {s.last_check && <p className="text-xs text-subtle">Last checked {formatRelative(s.last_check.checked_at)}{s.last_check.error && <span className="text-sev-critical"> · {s.last_check.error}</span>}</p>}
              {s.last_check && !s.last_check.error && !next && <p className="flex items-center gap-1.5 text-xs text-sev-low"><CheckCircle2 className="size-3.5" /> This installation is up to date.</p>}
              {(s.last_check?.rejected?.length ?? 0) > 0 && <p className="text-xs text-sev-critical">Ignored untrusted releases in the feed: {s.last_check!.rejected!.join("; ")}</p>}
            </div>
          </Panel>

          {next && (
            <Panel title={`Update available: ${next.version}`} description={`Released ${next.released_at}`} actions={<Badge variant={SEV[next.severity]}>{next.severity}</Badge>}>
              <div className="flex flex-col gap-3 text-sm" data-testid="update-available">
                <p className="font-medium">{next.summary}</p>
                {s.last_check?.path_note && <p className="text-xs text-sev-medium">{s.last_check.path_note}</p>}
                {next.notes && <pre className="max-h-72 overflow-auto rounded-md border bg-muted/40 p-3 text-xs whitespace-pre-wrap">{next.notes}</pre>}
                {manage && (s.updater.online
                  ? <Button className="self-start" disabled={busy || install.isPending} onClick={() => setConfirm(true)}><Download className="size-4" /> Install {next.version}</Button>
                  : <p className="rounded-md border border-sev-medium/40 bg-sev-medium/10 p-2 text-xs">The updater agent is not running, so this update cannot be installed from here. Start it (<span className="font-mono">docker compose --profile updater up -d updater</span>) or follow the manual steps in the maintenance guide.</p>)}
              </div>
            </Panel>
          )}

          <Panel title="Update history" bodyClassName="p-0">
            {s.jobs.length === 0 ? <p className="p-4 text-xs text-muted-foreground">No update has been installed through the updater yet.</p> : (
              <ul className="divide-y" data-testid="update-jobs">
                {s.jobs.map((j) => (
                  <li key={j.id} className="flex flex-col gap-1 px-4 py-3 text-xs">
                    <p className="flex flex-wrap items-center gap-2">
                      {j.status.state === "succeeded" ? <CheckCircle2 className="size-4 text-sev-low" /> : j.status.state === "failed" ? <XCircle className="size-4 text-sev-critical" /> : <Loader2 className="size-4 animate-spin" />}
                      <span className="font-medium">{j.from_version} → {j.version}</span>
                      <Badge variant="outline">{j.status.state}</Badge>
                      <span className="text-subtle">{j.source} · {j.requested_by} · {formatDateTime(j.requested_at)}</span>
                    </p>
                    {j.status.error && <p className="text-sev-critical">{j.status.error}</p>}
                    {j.status.steps.length > 0 && (
                      <details><summary className="cursor-pointer text-muted-foreground">{j.status.steps.length} steps</summary>
                        <ol className="mt-1 space-y-0.5">{j.status.steps.map((st, i) => (
                          <li key={i} className={st.ok ? "" : "text-sev-critical"}><span className="font-mono">{st.step}</span> {st.ok ? "✓" : "✗"} <span className="text-subtle">{st.detail.slice(0, 200)}</span></li>
                        ))}</ol>
                      </details>
                    )}
                  </li>
                ))}
              </ul>
            )}
          </Panel>
        </div>

        <div className="flex flex-col gap-5">
          <Panel title="Updater agent">
            <div className="flex flex-col gap-1.5 text-xs" data-testid="updater-status">
              {s.updater.online
                ? <p className="flex items-center gap-1.5 text-sev-low"><CheckCircle2 className="size-3.5" /> Running (v{s.updater.version}, seen {formatRelative(s.updater.at!)})</p>
                : <p className="flex items-center gap-1.5 text-sev-medium"><ShieldAlert className="size-3.5" /> {s.updater.installed ? "Installed but not responding" : "Not installed"}</p>}
              <p className="text-muted-foreground">Trusted release keys: {s.trusted_keys.length ? <span className="font-mono">{s.trusted_keys.join(", ")}</span> : <span className="text-sev-critical">none: updates cannot be verified</span>}</p>
            </div>
          </Panel>
          <PolicyPanel s={s} manage={manage} saving={savePolicy.isPending} onSave={(p) => savePolicy.mutate(p)} />
          {manage && (
            <Panel title="Offline update" description="For installations without internet access: upload the signed bundle supplied by Clarus-IT.">
              <label className="flex flex-col gap-2 text-xs">
                <input type="file" accept=".tar" aria-label="Offline bundle" disabled={upload.isPending || busy} onChange={(e) => { const f = e.target.files?.[0]; if (f) upload.mutate(f); e.target.value = "" }} />
                {upload.isPending && <span className="flex items-center gap-1.5"><Loader2 className="size-3.5 animate-spin" /> Uploading and verifying the signature…</span>}
              </label>
            </Panel>
          )}
          {manage && (
            <Panel title="Support" description="Send this to Clarus-IT support with your bug report: versions, health and recent failures. No secrets, alert contents or evidence.">
              <Button variant="outline" asChild><a href={apiUrl("/system/support-bundle")}><PackageOpen className="size-4" /> Download support bundle</a></Button>
            </Panel>
          )}
        </div>
      </div>
      {next && (
        <ConfirmDialog open={confirm} onOpenChange={setConfirm} title={`Install VEXORA ${next.version}?`}
          description="The updater backs up the database, runs migrations, switches to the new version and checks its health. If the new version does not become healthy it rolls back automatically. Users may see a short interruption (about a minute)."
          confirmLabel="Install now" onConfirm={async () => { await install.mutateAsync(next.version) }} />
      )}
    </>
  )
}

function PolicyPanel({ s, manage, saving, onSave }: { s: UpdateStatus; manage: boolean; saving: boolean; onSave: (p: object) => void }) {
  const [p, setP] = useState(s.policy)
  const dirty = JSON.stringify(p) !== JSON.stringify(s.policy)
  return (
    <Panel title="Update policy" description="Automatic installs happen only inside the maintenance window (UTC) and only with the updater running.">
      <div className="flex flex-col gap-2 text-xs" data-testid="update-policy">
        <label className="flex items-center justify-between gap-2">Channel
          <select aria-label="Channel" className="h-8 rounded-md border bg-background px-2" disabled={!manage} value={p.channel} onChange={(e) => setP({ ...p, channel: e.target.value })}>
            <option value="stable">stable</option><option value="beta">beta</option>
          </select>
        </label>
        <label className="flex items-center justify-between gap-2">Install automatically
          <select aria-label="Install automatically" className="h-8 rounded-md border bg-background px-2" disabled={!manage} value={p.auto_install} onChange={(e) => setP({ ...p, auto_install: e.target.value as UpdateStatus["policy"]["auto_install"] })}>
            <option value="off">never (notify only)</option><option value="security">security releases</option><option value="all">all releases</option>
          </select>
        </label>
        <label className="flex items-center justify-between gap-2">Window starts (UTC hour)
          <input aria-label="Window start" type="number" min={0} max={23} className="h-8 w-20 rounded-md border bg-background px-2" disabled={!manage} value={p.window_start_hour} onChange={(e) => setP({ ...p, window_start_hour: Number(e.target.value) })} />
        </label>
        <label className="flex items-center justify-between gap-2">Window length (hours)
          <input aria-label="Window length" type="number" min={1} max={12} className="h-8 w-20 rounded-md border bg-background px-2" disabled={!manage} value={p.window_hours} onChange={(e) => setP({ ...p, window_hours: Number(e.target.value) })} />
        </label>
        {manage && <Button size="sm" className="self-end" disabled={!dirty || saving} onClick={() => onSave(p)}>Save policy</Button>}
      </div>
    </Panel>
  )
}
