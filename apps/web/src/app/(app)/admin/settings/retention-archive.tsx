"use client"

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import Link from "next/link"
import { useState } from "react"
import { toast } from "sonner"
import { Archive, Download, Trash2, TriangleAlert } from "lucide-react"

import { ConfirmDialog } from "@/components/common/confirm-dialog"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Switch } from "@/components/ui/switch"
import { api, apiUrl } from "@/lib/api"
import { formatDateTime, formatRelative } from "@/lib/format"
import { toastError } from "@/lib/hooks"
import type { PlatformSettings } from "@/lib/types"
import { cn } from "@/lib/utils"

interface ArchiveList {
  provider: { name: string; vendor: string } | null
  totals: Record<string, number>
  items: { id: string; dataset: string; rows: number; oldest_at: string | null; newest_at: string | null; provider: string; created_at: string; can_download?: boolean }[]
}

const DATASET: Record<string, string> = {
  closed_alerts: "Alerts",
  copilot_conversations: "Copilot conversations",
  hunt_runs: "Hunt results",
  audit_logs: "Audit log",
  cases: "Cases",
  incidents: "Incidents",
  response_actions: "Response actions",
  orchestration_runs: "Orchestration runs",
  ai_invocations: "AI calls",
  connector_sync_jobs: "Connector syncs",
  playbook_runs: "Playbook runs",
  skill_runs: "Skill runs",
  notification_deliveries: "Notification deliveries",
  schedule_executions: "Schedule executions",
  detection_hits: "Detection matches",
}

type Item = ArchiveList["items"][number]

const day = (iso: string | null) => (iso ? new Date(iso).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" }) : "—")

/** Archive-before-delete switch, the provider it uses, and the archives written so far. */
export function RetentionArchive({ enabled, editable, saving, canDownload, onChange }: {
  enabled: boolean; editable: boolean; saving: boolean; canDownload: boolean; onChange: (v: boolean) => void
}) {
  const q = useQuery({ queryKey: ["retention", "archives"], queryFn: () => api<ArchiveList>("/settings/retention/archives") })
  const qc = useQueryClient()
  const [del, setDel] = useState<Item | null>(null)
  const remove = useMutation({
    mutationFn: (a: Item) => api(`/settings/retention/archives/${a.id}`, { method: "DELETE" }),
    onSuccess: () => {
      toast.success("Archive deleted")
      void qc.invalidateQueries({ queryKey: ["retention", "archives"] })
    },
    onError: (e) => toastError(e),
  })
  const provider = q.data?.provider
  const blocked = enabled && q.data && !provider
  return (
    <div className="flex flex-col gap-3 rounded-md border" data-testid="retention-archive">
      <div className="flex items-start justify-between gap-4 px-4 pt-3">
        <div className="min-w-0">
          <p className="text-sm font-medium">Archive to the storage provider before deleting</p>
          <p className="mt-0.5 text-xs text-muted-foreground">
            Data past its period is encrypted (AES-256-GCM) and sent to the storage provider as compressed JSON Lines, then removed from the database. Nothing is removed if the upload fails.
            The archive key comes from the platform secret: keep <span className="font-mono">VEXORA_SECRET_KEY</span> with your backups, or the archives cannot be read.
          </p>
          <p className={cn("mt-2 flex items-center gap-1.5 text-xs", blocked ? "text-sev-high" : "text-muted-foreground")}>
            {blocked ? <TriangleAlert className="size-3.5 shrink-0" /> : <Archive className="size-3.5 shrink-0" />}
            {q.data === undefined ? "Checking the storage provider…"
              : provider ? <>Archives go to <span className="font-medium text-foreground">{provider.name}</span></>
              : <>No storage provider is enabled and tested{enabled ? ": retention deletes nothing until one is" : ""}. <Link href="/integrations/storage" className="underline">Connect one</Link></>}
          </p>
        </div>
        <Switch aria-label="Archive to the storage provider before deleting" checked={enabled} disabled={!editable || saving} onCheckedChange={onChange} />
      </div>
      <ArchiveDays editable={editable} />
      {q.data && q.data.items.length > 0 && (
        <div className="border-t">
          <div className="flex flex-wrap gap-x-4 gap-y-1 px-4 py-2 text-xs text-muted-foreground">
            <span className="font-medium text-foreground">Archived so far:</span>
            {Object.entries(q.data.totals).map(([k, n]) => <span key={k}>{DATASET[k] ?? k} <span className="tabular font-medium text-foreground">{n.toLocaleString()}</span></span>)}
          </div>
          <ul className="max-h-64 divide-y overflow-y-auto border-t text-sm" data-testid="archive-list">
            {q.data.items.map((a) => (
              <li key={a.id} className="flex items-center gap-3 px-4 py-2">
                <span className="w-40 shrink-0">{DATASET[a.dataset] ?? a.dataset}</span>
                <span className="tabular w-24 shrink-0 text-right text-xs">{a.rows.toLocaleString()} rows</span>
                <span className="min-w-0 flex-1 truncate text-xs text-muted-foreground">{day(a.oldest_at)} – {day(a.newest_at)} · {a.provider}</span>
                <span className="shrink-0 text-xs text-muted-foreground" title={formatDateTime(a.created_at)}>{formatRelative(a.created_at)}</span>
                {canDownload && a.can_download !== false && (
                  <a href={apiUrl(`/settings/retention/archives/${a.id}/download`)} className="shrink-0 text-muted-foreground hover:text-foreground" aria-label="Download archive" title="Download (decrypted, .jsonl.gz)">
                    <Download className="size-4" />
                  </a>
                )}
                {canDownload && a.can_download !== false && (
                  <button type="button" onClick={() => setDel(a)} className="shrink-0 text-muted-foreground hover:text-sev-high" aria-label="Delete archive" title="Delete from the storage provider">
                    <Trash2 className="size-4" />
                  </button>
                )}
              </li>
            ))}
          </ul>
        </div>
      )}
      {q.data && q.data.items.length === 0 && <p className="px-4 pb-3 text-xs text-muted-foreground">No archive written yet.</p>}
      <ConfirmDialog open={del !== null} onOpenChange={(o) => !o && setDel(null)} title="Delete archive" destructive confirmLabel="Delete"
        description={<>The archive of {del ? (DATASET[del.dataset] ?? del.dataset) : ""} ({del?.rows.toLocaleString()} rows) is removed from {del?.provider} and cannot be recovered. The deletion is recorded in the audit log.</>}
        onConfirm={async () => { if (del) await remove.mutateAsync(del) }} />
    </div>
  )
}

/** How long archives themselves are kept (retention.archive_days; 0 = forever). */
function ArchiveDays({ editable }: { editable: boolean }) {
  const qc = useQueryClient()
  const settings = useQuery({ queryKey: ["settings"], queryFn: () => api<PlatformSettings>("/settings") })
  const current = settings.data?.retention.archive_days ?? 0
  const [value, setValue] = useState<string | null>(null)
  const save = useMutation({
    mutationFn: (days: number) => api<PlatformSettings>("/settings", { method: "PATCH", body: { retention: { archive_days: days } } }),
    onSuccess: (s) => {
      qc.setQueryData(["settings"], s)
      setValue(null)
      toast.success("Archive retention saved")
    },
    onError: (e) => toastError(e),
  })
  const shown = value ?? String(current)
  const dirty = value !== null && Number(value || 0) !== current
  return (
    <form className="flex flex-wrap items-end gap-2 px-4" data-testid="archive-days" onSubmit={(e) => { e.preventDefault(); e.stopPropagation(); save.mutate(Number(value || 0)) }}>
      <div className="min-w-0 flex-1">
        <label htmlFor="ret-archive_days" className="text-[13px] font-medium">Delete archives after (days)</label>
        <p className="mt-0.5 text-xs text-muted-foreground">Archives older than this are deleted from the storage provider on the daily run (audited). 0 keeps them forever; otherwise 30–3650.</p>
      </div>
      <Input id="ret-archive_days" type="number" min={0} max={3650} className="w-28" disabled={!editable || settings.isPending} value={shown}
        onChange={(e) => setValue(e.target.value)} />
      {editable && <Button type="submit" variant="outline" disabled={!dirty || save.isPending}>Save</Button>}
    </form>
  )
}
