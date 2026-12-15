"use client"

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { CheckCircle2, Download, GitBranch, Loader2, PackageOpen, RefreshCw, ShieldAlert, XCircle } from "lucide-react"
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
interface GitCommit { sha: string; subject: string; author: string; date: string; version?: string | null }
interface GitState {
  branch: string; remote: string | null; checked_at: string; error?: string
  head?: GitCommit; remote_head?: GitCommit; behind?: number; ahead?: number; commits?: GitCommit[]; dirty?: string[]
}
interface UpdateStatus {
  mode: "git" | "release"
  git: GitState | null
  git_check_pending: boolean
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
    refetchInterval: (x) => x.state.data?.git_check_pending || x.state.data?.jobs.some((j) => ["queued", "running"].includes(j.status.state)) ? 3000 : 30_000,
  })
  const refresh = () => void qc.invalidateQueries({ queryKey: ["system"] })
  const check = useMutation({ mutationFn: () => api("/system/updates/check", { method: "POST" }), onSuccess: refresh, onError: (e) => toastError(e) })
  const installGit = useMutation({
    mutationFn: (commit: string) => api("/system/updates/install-git", { method: "POST", body: { commit } }),
    onSuccess: () => { toast.success("Update requested: the updater starts within seconds"); refresh() },
    onError: (e) => toastError(e),
  })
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
  const git = s.mode === "git"
  const g = s.git
  return (
    <>
      <PageHeader title="System & Updates"
        description={git
          ? "This installation is a Git checkout. The updater agent fetches the branch and, when you install, fast-forwards the code, builds the images and switches over with a database backup, health check and automatic rollback."
          : "This installation pulls signed releases from the Clarus-IT update channel (outbound HTTPS only). The updater agent installs them with a database backup, health check and automatic rollback."} />
      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_380px]">
        <div className="flex flex-col gap-5">
          {git ? (
            <GitPanel s={s} manage={manage} busy={busy} checking={check.isPending || s.git_check_pending} onCheck={() => check.mutate()} onInstall={setConfirm} />
          ) : (
          <Panel title="Version" actions={manage && <Button variant="outline" size="sm" disabled={check.isPending || !s.feed_configured} onClick={() => check.mutate()}>{check.isPending ? <Loader2 className="size-3.5 animate-spin" /> : <RefreshCw className="size-3.5" />} Check for updates</Button>}>
            <div className="flex flex-col gap-2 text-sm" data-testid="version-panel">
              <p>Running <span className="font-mono font-semibold">{s.current_version}</span> · channel <Badge variant="outline">{s.channel}</Badge></p>
              {!s.feed_configured && <p className="text-xs text-muted-foreground">No update feed configured. Set <span className="font-mono">VEXORA_UPDATE_FEED_URL</span> (outbound HTTPS), or use offline bundles below.</p>}
              {s.last_check && <p className="text-xs text-subtle">Last checked {formatRelative(s.last_check.checked_at)}{s.last_check.error && <span className="text-sev-critical"> · {s.last_check.error}</span>}</p>}
              {s.last_check && !s.last_check.error && !next && <p className="flex items-center gap-1.5 text-xs text-sev-low"><CheckCircle2 className="size-3.5" /> This installation is up to date.</p>}
              {(s.last_check?.rejected?.length ?? 0) > 0 && <p className="text-xs text-sev-critical">Ignored untrusted releases in the feed: {s.last_check!.rejected!.join("; ")}</p>}
            </div>
          </Panel>
          )}

          {!git && next && (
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
              {!s.updater.online && <p className="text-muted-foreground">Start it on the server, in the installation folder: <span className="font-mono">docker compose --profile updater up -d --build updater</span>. A Git checkout is detected automatically (git mode).</p>}
              {git && <p className="flex items-center gap-1.5 text-muted-foreground"><GitBranch className="size-3.5" /> Git mode · branch <span className="font-mono">{g?.branch ?? "main"}</span></p>}
              {!git && <p className="text-muted-foreground">Trusted release keys: {s.trusted_keys.length ? <span className="font-mono">{s.trusted_keys.join(", ")}</span> : <span className="text-sev-critical">none: updates cannot be verified</span>}</p>}
            </div>
          </Panel>
          <PolicyPanel s={s} manage={manage} saving={savePolicy.isPending} onSave={(p) => savePolicy.mutate(p)} />
          {manage && !git && (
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
      {git && g?.remote_head && (
        <ConfirmDialog open={confirm} onOpenChange={setConfirm} title={`Install ${g.behind} new commit${g.behind === 1 ? "" : "s"} from ${g.branch}?`}
          description="The updater backs up the database, fast-forwards the code, builds the new images (a few minutes), runs migrations, switches over and checks health. If anything fails it returns to the previous commit and images, and restores the database if needed. Users may see a short interruption."
          confirmLabel="Install now" onConfirm={async () => { await installGit.mutateAsync(g.remote_head!.sha) }} />
      )}
      {!git && next && (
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
        {s.mode !== "git" && <label className="flex items-center justify-between gap-2">Channel
          <select aria-label="Channel" className="h-8 rounded-md border bg-background px-2" disabled={!manage} value={p.channel} onChange={(e) => setP({ ...p, channel: e.target.value })}>
            <option value="stable">stable</option><option value="beta">beta</option>
          </select>
        </label>}
        <label className="flex items-center justify-between gap-2">Install automatically
          <select aria-label="Install automatically" className="h-8 rounded-md border bg-background px-2" disabled={!manage} value={p.auto_install} onChange={(e) => setP({ ...p, auto_install: e.target.value as UpdateStatus["policy"]["auto_install"] })}>
            <option value="off">never (notify only)</option>{s.mode !== "git" && <option value="security">security releases</option>}<option value="all">{s.mode === "git" ? "every new commit" : "all releases"}</option>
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

function GitPanel({ s, manage, busy, checking, onCheck, onInstall }: { s: UpdateStatus; manage: boolean; busy: boolean; checking: boolean; onCheck: () => void; onInstall: (v: boolean) => void }) {
  const g = s.git
  const behind = g?.behind ?? 0
  const blocked = (g?.ahead ?? 0) > 0 || (g?.dirty?.length ?? 0) > 0
  return (
    <>
      <Panel title="Version" actions={manage && <Button variant="outline" size="sm" disabled={checking || !s.updater.online} onClick={onCheck}>{checking ? <Loader2 className="size-3.5 animate-spin" /> : <RefreshCw className="size-3.5" />} Check for updates</Button>}>
        <div className="flex flex-col gap-2 text-sm" data-testid="version-panel">
          <p>Running <span className="font-mono font-semibold">{s.current_version}</span>{g?.head?.sha && <> · commit <span className="font-mono">{g.head.sha.slice(0, 10)}</span></>}</p>
          {g?.head?.subject && <p className="text-xs text-muted-foreground">{g.head.subject} · {formatRelative(g.head.date)}</p>}
          {g?.remote && <p className="flex items-center gap-1.5 text-xs text-subtle"><GitBranch className="size-3.5" /> <span className="font-mono">{g.remote}</span> · {g.branch}</p>}
          {!g && <p className="text-xs text-muted-foreground">{checking ? "Fetching from the repository…" : "Not checked yet."}</p>}
          {g && <p className="text-xs text-subtle">Last checked {formatRelative(g.checked_at)}{checking && " · checking…"}{g.error && <span className="text-sev-critical"> · {g.error}</span>}</p>}
          {g && !g.error && behind === 0 && <p className="flex items-center gap-1.5 text-xs text-sev-low"><CheckCircle2 className="size-3.5" /> This installation is up to date with {g.branch}.</p>}
          {(g?.ahead ?? 0) > 0 && <p className="text-xs text-sev-medium">The server checkout has {g!.ahead} local commit(s) that are not on {g!.branch}; updates from the web are disabled until that is resolved.</p>}
          {(g?.dirty?.length ?? 0) > 0 && <p className="text-xs text-sev-medium">Files changed by hand on the server: <span className="font-mono">{g!.dirty!.join(", ")}</span>. Commit or revert them before updating.</p>}
        </div>
      </Panel>
      {g && behind > 0 && g.remote_head && (
        <Panel title={`Update available: ${behind} new commit${behind === 1 ? "" : "s"}`} description={g.remote_head.version ? `Version ${g.remote_head.version} · ${formatRelative(g.remote_head.date)}` : undefined}>
          <div className="flex flex-col gap-3 text-sm" data-testid="update-available">
            <ol className="max-h-72 divide-y overflow-auto rounded-md border text-xs">
              {(g.commits ?? []).map((c) => (
                <li key={c.sha} className="flex items-start justify-between gap-3 px-3 py-2">
                  <span className="min-w-0"><span className="font-medium">{c.subject}</span><span className="block text-[11px] text-subtle">{c.author} · {formatRelative(c.date)}</span></span>
                  <span className="shrink-0 font-mono text-[11px] text-subtle">{c.sha.slice(0, 7)}</span>
                </li>
              ))}
            </ol>
            {manage && (s.updater.online
              ? <Button className="self-start" disabled={busy || blocked} onClick={() => onInstall(true)}><Download className="size-4" /> Install update</Button>
              : <p className="rounded-md border border-sev-medium/40 bg-sev-medium/10 p-2 text-xs">The updater agent is not running. Start it on the server: <span className="font-mono">docker compose --profile updater up -d --build updater</span></p>)}
          </div>
        </Panel>
      )}
    </>
  )
}
