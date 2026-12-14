"use client"

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import Link from "next/link"
import { useParams } from "next/navigation"
import { ArrowLeft, ArrowUpRight, Check, Download, Loader2, Plus, UserCheck, X } from "lucide-react"
import { useState } from "react"
import { toast } from "sonner"

import { AlertStatusBadge, SeverityBadge } from "@/components/soc-operations/alerts/severity-badge"
import { FormError } from "@/components/auth/form-bits"
import { IncidentStatusBadge, PriorityBadge } from "@/components/soc-operations/incidents/incident-ui"
import { InvestigationStatusBadge, VerdictBadge } from "@/components/soc-operations/investigations/badges"
import { PageHeader } from "@/components/layout/page-header"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import {
  Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle,
} from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Panel } from "@/components/ui/panel"
import { ErrorState, LoadingState } from "@/components/ui/states"
import { Textarea } from "@/components/ui/textarea"
import { api, apiUrl, errorLines } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import { formatDateTime, formatRelative } from "@/lib/format"
import { toastError } from "@/lib/hooks"
import {
  CATEGORIES, duration, ESCALATION_LABELS, INCIDENT_STATUSES, RESOLUTIONS, STATUS_LABEL,
  type IncidentDetail, type IncidentStatus,
} from "@/lib/incidents"
import type { Verdict } from "@/lib/investigations"
import { cn } from "@/lib/utils"

const STAGE_TIME: Partial<Record<IncidentStatus, keyof IncidentDetail>> = {
  new: "detected_at", acknowledged: "acknowledged_at", containment: "contained_at", recovery: "recovered_at", closed: "closed_at",
}
const ENTRY_TEXT: Record<string, string> = {
  created: "raised the incident", linked: "linked evidence", escalation: "escalated", status_change: "changed the status",
  assignment: "changed the assignee", task_added: "added a task", task_status: "updated a task", note: "added a note",
  evidence: "added evidence",
}

export function IncidentDetailView() {
  const { id } = useParams<{ id: string }>()
  const { can, me } = useAuth()
  const qc = useQueryClient()
  const [dialog, setDialog] = useState<"close" | "escalate" | null>(null)
  const q = useQuery({ queryKey: ["incidents", id], queryFn: () => api<IncidentDetail>(`/incidents/${id}`), refetchInterval: 20_000 })
  const refresh = () => { void qc.invalidateQueries({ queryKey: ["incidents"] }) }
  const move = useMutation({
    mutationFn: (body: object) => api(`/incidents/${id}/status`, { method: "POST", body }),
    onSuccess: () => { refresh(); toast.success("Status updated") },
    onError: (e) => toastError(e),
  })
  const patch = useMutation({
    mutationFn: (body: object) => api(`/incidents/${id}`, { method: "PATCH", body }),
    onSuccess: () => { refresh(); toast.success("Incident updated") },
    onError: (e) => toastError(e),
  })

  if (q.isPending) return <LoadingState />
  if (q.isError) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />
  const inc = q.data
  const closed = inc.status === "closed"
  const update = can("incidents.update") && !closed
  const idx = INCIDENT_STATUSES.indexOf(inc.status)
  const next = closed ? [] : INCIDENT_STATUSES.slice(idx + 1, -1)

  return (
    <>
      <Button variant="ghost" size="sm" asChild className="mb-3 -ml-2 text-muted-foreground">
        <Link href="/incidents"><ArrowLeft className="size-3.5" /> Incidents</Link>
      </Button>
      <PageHeader
        title={inc.title}
        description={<span className="text-xs"><span className="font-mono">{inc.ref}</span> · {CATEGORIES[inc.category]} · raised {formatRelative(inc.created_at)}{inc.created_by && <> by {inc.created_by.name}</>} · assignee {inc.assignee?.name ?? "none"}</span>}
        meta={<span className="inline-flex flex-wrap gap-1"><PriorityBadge priority={inc.priority} /><SeverityBadge severity={inc.severity} /><IncidentStatusBadge status={inc.status} />
          {inc.resolution && <Badge variant="outline">{RESOLUTIONS[inc.resolution]}</Badge>}{inc.escalation_level > 0 && <Badge variant="high">Escalated: {inc.escalation_label}</Badge>}</span>}
        actions={(
          <>
            <Button variant="outline" asChild><a href={apiUrl(`/incidents/${id}/handover`, { format: "md" })}><Download className="size-4" /> Handover</a></Button>
            {can("incidents.assign") && !closed && inc.assignee?.id !== me.user.id && <Button variant="outline" onClick={() => patch.mutate({ assignee_id: me.user.id })}><UserCheck className="size-4" /> Assign to me</Button>}
            {can("incidents.create") && !closed && inc.escalation_level < 3 && <Button variant="outline" onClick={() => setDialog("escalate")}><ArrowUpRight className="size-4" /> Escalate</Button>}
            {update && <Button onClick={() => setDialog("close")}>Close incident</Button>}
            {closed && can("incidents.update") && <Button variant="outline" onClick={() => move.mutate({ status: "acknowledged", note: "reopened" })}>Reopen</Button>}
          </>
        )}
      />

      <Panel title="Lifecycle" className="mb-5">
        <ol className="grid gap-2 sm:grid-cols-6" data-testid="lifecycle">
          {INCIDENT_STATUSES.map((s, i) => {
            const at = STAGE_TIME[s] ? (inc[STAGE_TIME[s]!] as string | null) : null
            const reached = i <= idx
            return (
              <li key={s} className={cn("rounded-md border px-2 py-1.5 text-xs", i === idx ? "border-primary bg-primary/10" : reached ? "bg-muted/50" : "opacity-60")}>
                <p className="font-medium">{STATUS_LABEL[s]}</p>
                <p className="text-[11px] text-subtle">{at ? formatDateTime(at) : reached ? "reached" : "—"}</p>
                {update && next.includes(s) && <Button size="xs" variant="outline" className="mt-1" disabled={move.isPending} onClick={() => move.mutate({ status: s })}>Move here</Button>}
              </li>
            )
          })}
        </ol>
        <dl className="mt-3 grid grid-cols-2 gap-2 text-xs sm:grid-cols-4">
          {([["Time to acknowledge", inc.metrics.time_to_acknowledge], ["Time to contain", inc.metrics.time_to_contain],
            ["Time to recover", inc.metrics.time_to_recover], ["Time to close", inc.metrics.time_to_close]] as const).map(([l, v]) => (
            <div key={l} className="rounded-md border px-2 py-1.5"><dt className="text-subtle">{l}</dt><dd className="tabular text-sm font-medium">{duration(v)}</dd></div>
          ))}
        </dl>
        <p className="mt-2 text-[11px] text-subtle">Measured from the earliest linked evidence ({formatDateTime(inc.detected_at)}).</p>
      </Panel>

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_minmax(0,400px)]">
        <div className="flex min-w-0 flex-col gap-5">
          <Panel title="Summary">
            <p className="text-sm whitespace-pre-wrap">{inc.summary ?? <span className="text-muted-foreground">No summary recorded.</span>}</p>
            {inc.lessons_learned && <><p className="mt-3 text-xs font-medium text-subtle">Lessons learned</p><p className="text-sm whitespace-pre-wrap">{inc.lessons_learned}</p></>}
          </Panel>
          <TasksPanel inc={inc} canEdit={update} onDone={refresh} />
          <Panel title={`Linked investigations (${inc.investigations.length})`} bodyClassName="p-0">
            {inc.investigations.length === 0 ? <p className="px-4 py-3 text-sm text-muted-foreground">None.</p> : (
              <ul className="divide-y">
                {inc.investigations.map((v) => (
                  <li key={v.id} className="px-4 py-2 text-xs">
                    <p className="flex items-center gap-2"><Link href={`/investigations/${v.id}`} className="font-medium hover:underline"><span className="font-mono">{v.ref}</span> {v.title}</Link>
                      <InvestigationStatusBadge status={v.status as "open"} /><VerdictBadge verdict={v.verdict as Verdict | null} /></p>
                    {v.conclusion && <p className="mt-0.5 text-muted-foreground">{v.conclusion}</p>}
                  </li>
                ))}
              </ul>
            )}
          </Panel>
          <Panel title={`Alerts (${inc.alerts.length})`} description="Directly linked or from linked investigations" bodyClassName="p-0">
            {inc.alerts.length === 0 ? <p className="px-4 py-3 text-sm text-muted-foreground">None.</p> : (
              <ul className="max-h-96 divide-y overflow-y-auto">
                {inc.alerts.map((a) => (
                  <li key={a.id} className="flex items-center gap-2 px-4 py-2 text-xs">
                    <SeverityBadge severity={a.severity} />
                    <Link href={`/alerts/${a.id}`} className="line-clamp-1 flex-1 hover:underline">{a.title}</Link>
                    <span className="hidden font-mono text-subtle md:inline">{a.asset ?? ""}</span>
                    <AlertStatusBadge status={a.status} />
                    <span className="w-20 text-right text-subtle" title={formatDateTime(a.event_time)}>{formatRelative(a.event_time)}</span>
                  </li>
                ))}
              </ul>
            )}
          </Panel>
        </div>
        <div className="flex flex-col gap-5">
          <Panel title="Affected entities">
            {inc.entities.length === 0 ? <p className="text-xs text-muted-foreground">None registered for the linked alerts.</p> : (
              <div className="flex flex-wrap gap-1">{inc.entities.map((e) => (
                <Link key={e.id} href={`/attack-graph?entity=${e.id}&hours=72`}><Badge variant="outline" className="font-mono hover:bg-muted"><span className="text-subtle">{e.type}</span>{e.value}<span className="text-subtle">×{e.alerts}</span></Badge></Link>
              ))}</div>
            )}
            {inc.mitre_techniques.length > 0 && <p className="mt-2 flex flex-wrap gap-1">{inc.mitre_techniques.map((t) => <Badge key={t} variant="outline" className="font-mono">{t}</Badge>)}</p>}
          </Panel>
          <EvidencePanel inc={inc} canAdd={update} onDone={refresh} />
          <ApprovalHistory inc={inc} />
          <ActivityPanel inc={inc} canNote={update} onDone={refresh} />
        </div>
      </div>
      {dialog === "close" && <CloseDialog id={id} openTasks={inc.open_tasks} onClose={() => setDialog(null)} onDone={refresh} />}
      {dialog === "escalate" && <EscalateDialog id={id} level={inc.escalation_level} onClose={() => setDialog(null)} onDone={refresh} />}
    </>
  )
}

function TasksPanel({ inc, canEdit, onDone }: { inc: IncidentDetail; canEdit: boolean; onDone: () => void }) {
  const [title, setTitle] = useState("")
  const [phase, setPhase] = useState("containment")
  const add = useMutation({
    mutationFn: () => api(`/incidents/${inc.id}/tasks`, { method: "POST", body: { title, phase } }),
    onSuccess: () => { setTitle(""); onDone() },
    onError: (e) => toastError(e),
  })
  const set = useMutation({
    mutationFn: ({ task, status }: { task: string; status: string }) => api(`/incidents/${inc.id}/tasks/${task}`, { method: "PATCH", body: { status } }),
    onSuccess: onDone,
    onError: (e) => toastError(e),
  })
  return (
    <Panel title="Response tasks" description="Containment, eradication and recovery actions. Tracking only; nothing is executed automatically.">
      {inc.tasks.length === 0 ? <p className="text-xs text-muted-foreground">No tasks yet.</p> : (
        <ul className="space-y-1.5" data-testid="tasks">
          {inc.tasks.map((t) => (
            <li key={t.id} className="flex items-center gap-2 text-xs">
              {t.status === "done" ? <Check className="size-3.5 text-sev-low" /> : t.status === "cancelled" ? <X className="size-3.5 text-subtle" /> : <span className="size-3.5 rounded-sm border" aria-hidden />}
              <span className={cn("flex-1", t.status !== "open" && "text-muted-foreground line-through")}>{t.title}</span>
              <Badge variant="outline" className="capitalize">{t.phase}</Badge>
              {canEdit && t.status === "open" && (
                <>
                  <Button size="xs" variant="outline" onClick={() => set.mutate({ task: t.id, status: "done" })}>Done</Button>
                  <Button size="xs" variant="ghost" onClick={() => set.mutate({ task: t.id, status: "cancelled" })}>Cancel</Button>
                </>
              )}
              {canEdit && t.status !== "open" && <Button size="xs" variant="ghost" onClick={() => set.mutate({ task: t.id, status: "open" })}>Reopen</Button>}
            </li>
          ))}
        </ul>
      )}
      {canEdit && (
        <form className="mt-3 flex flex-col gap-2 sm:flex-row" onSubmit={(e) => { e.preventDefault(); if (title.trim().length >= 3) add.mutate() }}>
          <Input aria-label="New task" placeholder="e.g. Isolate host from the network" className="h-8 text-xs" value={title} onChange={(e) => setTitle(e.target.value)} />
          <select aria-label="Task phase" className="h-8 rounded-md border bg-background px-2 text-xs" value={phase} onChange={(e) => setPhase(e.target.value)}>
            {["containment", "eradication", "recovery", "other"].map((p) => <option key={p} value={p}>{p}</option>)}
          </select>
          <Button size="sm" type="submit" disabled={title.trim().length < 3 || add.isPending}><Plus className="size-3.5" /> Add task</Button>
        </form>
      )}
    </Panel>
  )
}

function ActivityPanel({ inc, canNote, onDone }: { inc: IncidentDetail; canNote: boolean; onDone: () => void }) {
  const [body, setBody] = useState("")
  const add = useMutation({
    mutationFn: () => api(`/incidents/${inc.id}/notes`, { method: "POST", body: { body } }),
    onSuccess: () => { setBody(""); onDone() },
    onError: (e) => toastError(e),
  })
  return (
    <Panel title="Activity">
      {canNote && (
        <form className="mb-3 flex flex-col gap-2" onSubmit={(e) => { e.preventDefault(); if (body.trim()) add.mutate() }}>
          <Textarea aria-label="Add a note" rows={2} className="text-xs" placeholder="Actions taken, decisions, hand-over notes…" value={body} onChange={(e) => setBody(e.target.value)} />
          <Button size="sm" type="submit" className="self-end" disabled={!body.trim() || add.isPending}>Add note</Button>
        </form>
      )}
      <ol className="max-h-[560px] space-y-2 overflow-y-auto" data-testid="activity">
        {[...inc.entries].reverse().map((e) => (
          <li key={e.id} className="text-xs">
            <p className="text-subtle"><span className="font-medium text-foreground">{e.author?.name ?? "System"}</span> {ENTRY_TEXT[e.kind] ?? e.kind}
              {e.kind === "status_change" && <> to {STATUS_LABEL[e.data.after as IncidentStatus] ?? String(e.data.after)}{e.data.resolution ? ` (${String(e.data.resolution)})` : ""}</>}
              {e.kind === "escalation" && <> to {String(e.data.after)}</>}
              {e.kind === "task_status" && <> to {String(e.data.status)}</>}
              {" · "}<span title={formatDateTime(e.created_at)}>{formatRelative(e.created_at)}</span></p>
            {e.body && <p className="mt-0.5 whitespace-pre-wrap">{e.body}</p>}
          </li>
        ))}
      </ol>
    </Panel>
  )
}

function CloseDialog({ id, openTasks, onClose, onDone }: { id: string; openTasks: number; onClose: () => void; onDone: () => void }) {
  const [resolution, setResolution] = useState<keyof typeof RESOLUTIONS | null>(null)
  const [lessons, setLessons] = useState("")
  const [errors, setErrors] = useState<string[] | null>(null)
  const save = useMutation({
    mutationFn: () => api(`/incidents/${id}/status`, { method: "POST", body: { status: "closed", resolution, lessons_learned: lessons || null } }),
    onSuccess: () => { onDone(); toast.success("Incident closed"); onClose() },
    onError: (e) => setErrors(errorLines(e)),
  })
  return (
    <Dialog open onOpenChange={(o) => !o && !save.isPending && onClose()}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>Close incident</DialogTitle>
          <DialogDescription>{openTasks ? `${openTasks} response task(s) are still open; a "Resolved" closure requires them to be done or cancelled.` : "All response tasks are done or cancelled."}</DialogDescription>
        </DialogHeader>
        <div className="grid grid-cols-2 gap-2" role="radiogroup" aria-label="Resolution">
          {(Object.keys(RESOLUTIONS) as (keyof typeof RESOLUTIONS)[]).map((r) => (
            <button key={r} type="button" role="radio" aria-checked={resolution === r} onClick={() => setResolution(r)}
              className={cn("rounded-md border px-3 py-2 text-left text-sm", resolution === r ? "border-primary bg-primary/10" : "hover:bg-muted")}>{RESOLUTIONS[r]}</button>
          ))}
        </div>
        <Textarea aria-label="Lessons learned" rows={3} placeholder="Lessons learned (optional): root cause, what to improve" value={lessons} onChange={(e) => setLessons(e.target.value)} />
        <FormError lines={errors} />
        <DialogFooter>
          <Button variant="outline" onClick={onClose} disabled={save.isPending}>Cancel</Button>
          <Button onClick={() => save.mutate()} disabled={!resolution || save.isPending}>{save.isPending && <Loader2 className="size-4 animate-spin" />} Close incident</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function EscalateDialog({ id, level, onClose, onDone }: { id: string; level: number; onClose: () => void; onDone: () => void }) {
  const [target, setTarget] = useState(level + 1)
  const [reason, setReason] = useState("")
  const [errors, setErrors] = useState<string[] | null>(null)
  const save = useMutation({
    mutationFn: () => api(`/incidents/${id}/escalate`, { method: "POST", body: { level: target, reason } }),
    onSuccess: () => { onDone(); toast.success(`Escalated to ${ESCALATION_LABELS[target]}`); onClose() },
    onError: (e) => setErrors(errorLines(e)),
  })
  return (
    <Dialog open onOpenChange={(o) => !o && !save.isPending && onClose()}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>Escalate incident</DialogTitle>
          <DialogDescription>Currently at {ESCALATION_LABELS[level]}. The reason is recorded in the activity log and the audit trail.</DialogDescription>
        </DialogHeader>
        <div className="flex gap-2" role="radiogroup" aria-label="Escalation level">
          {ESCALATION_LABELS.map((l, i) => i > level && (
            <button key={l} type="button" role="radio" aria-checked={target === i} onClick={() => setTarget(i)}
              className={cn("flex-1 rounded-md border px-3 py-2 text-sm", target === i ? "border-primary bg-primary/10" : "hover:bg-muted")}>{l}</button>
          ))}
        </div>
        <Textarea aria-label="Escalation reason" rows={3} placeholder="Why is more help needed? (min 5 characters)" value={reason} onChange={(e) => setReason(e.target.value)} />
        <FormError lines={errors} />
        <DialogFooter>
          <Button variant="outline" onClick={onClose} disabled={save.isPending}>Cancel</Button>
          <Button onClick={() => save.mutate()} disabled={reason.trim().length < 5 || save.isPending}>{save.isPending && <Loader2 className="size-4 animate-spin" />} Escalate</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function fileSize(n: number): string {
  return n >= 1048576 ? `${(n / 1048576).toFixed(1)} MB` : n >= 1024 ? `${(n / 1024).toFixed(1)} KB` : `${n} B`
}

function EvidencePanel({ inc, canAdd, onDone }: { inc: IncidentDetail; canAdd: boolean; onDone: () => void }) {
  const [file, setFile] = useState<File | null>(null)
  const [desc, setDesc] = useState("")
  const [key, setKey] = useState(0)
  const upload = useMutation({
    mutationFn: () => {
      const fd = new FormData()
      fd.append("file", file!)
      if (desc.trim()) fd.append("description", desc.trim())
      return api<{ sha256: string }>(`/incidents/${inc.id}/evidence`, { method: "POST", body: fd })
    },
    onSuccess: (r) => { toast.success(`Evidence stored (SHA-256 ${r.sha256.slice(0, 12)}…)`); setFile(null); setDesc(""); setKey((k) => k + 1); onDone() },
    onError: (e) => toastError(e),
  })
  return (
    <Panel title={`Evidence (${inc.evidence.length})`} description="Immutable: files cannot be changed or removed; every download is audited and checked against its SHA-256.">
      {inc.evidence.length > 0 && (
        <ul className="mb-3 flex flex-col gap-2 text-xs" data-testid="evidence-list">
          {inc.evidence.map((v) => (
            <li key={v.id} className="rounded-sm border p-2">
              <p className="flex items-center gap-2"><span className="min-w-0 flex-1 truncate font-medium">{v.filename}</span>
                <a className="inline-flex items-center gap-1 text-primary hover:underline" href={apiUrl(`/incidents/${inc.id}/evidence/${v.id}/download`)}><Download className="size-3" /> Download</a></p>
              {v.description && <p className="text-muted-foreground">{v.description}</p>}
              <p className="text-subtle">{fileSize(v.size)} · {v.uploaded_by} · {formatDateTime(v.created_at)}</p>
              <p className="font-mono text-[10px] break-all text-subtle">SHA-256 {v.sha256}</p>
            </li>
          ))}
        </ul>
      )}
      {canAdd && (
        <div className="flex flex-col gap-2 text-xs">
          <input key={key} type="file" aria-label="Evidence file" onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
          <Input placeholder="Description (what, where, how collected)" value={desc} onChange={(e) => setDesc(e.target.value)} />
          <Button size="sm" variant="outline" className="self-start" disabled={!file || upload.isPending} onClick={() => upload.mutate()}>
            {upload.isPending ? <Loader2 className="size-4 animate-spin" /> : <Plus className="size-4" />} Add evidence
          </Button>
          <p className="text-[11px] text-subtle">Up to 50 MB. Stored in the active storage provider (encrypted) or the database.</p>
        </div>
      )}
    </Panel>
  )
}

function ApprovalHistory({ inc }: { inc: IncidentDetail }) {
  if (inc.response_actions.length === 0) return null
  return (
    <Panel title="Response approvals" description="Actions on this incident's alerts: who requested, approved and executed them.">
      <ul className="flex flex-col gap-2 text-xs" data-testid="approval-history">
        {inc.response_actions.map((a) => (
          <li key={a.id} className="rounded-sm border p-2">
            <p className="flex flex-wrap items-center gap-1.5"><Badge variant="outline">{a.status}</Badge><span className="font-medium">{a.capability}</span><span className="font-mono">{a.target}</span><span className="text-subtle">on {a.connector}</span></p>
            <p className="text-muted-foreground">Requested by {a.requested_by} · {formatDateTime(a.created_at)}: {a.reason}</p>
            {a.reviewed_by && <p className="text-muted-foreground">Reviewed by {a.reviewed_by} · {formatDateTime(a.reviewed_at)}{a.review_note && <> · “{a.review_note}”</>}</p>}
            {a.executed_by && <p className="text-muted-foreground">Executed by {a.executed_by} · {formatDateTime(a.executed_at)}</p>}
            {a.error && <p className="text-sev-critical">{a.error}</p>}
            <p className="font-mono text-[10px] text-subtle">payload SHA-256 {a.plan_sha256.slice(0, 16)}…</p>
          </li>
        ))}
      </ul>
    </Panel>
  )
}

