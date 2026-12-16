"use client"

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import Link from "next/link"
import { useParams } from "next/navigation"
import {
  Activity, AlertTriangle, ArrowLeft, ArrowUpRight, Check, ChevronDown,
  Download, FileLock2, Fingerprint, ListChecks, Loader2, MessageSquarePlus, Plus, Search,
  Siren, UserCheck, UserRound, X, Zap, type LucideIcon,
} from "lucide-react"
import { useMemo, useState, type ReactNode } from "react"
import { toast } from "sonner"

import { AlertStatusBadge, SeverityBadge } from "@/components/soc-operations/alerts/severity-badge"
import { FormError } from "@/components/auth/form-bits"
import { IncidentStatusBadge, PriorityBadge } from "@/components/soc-operations/incidents/incident-ui"
import { InvestigationStatusBadge, VerdictBadge } from "@/components/soc-operations/investigations/badges"
import { SlaTargets } from "@/components/soc-operations/sla/sla-ui"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import {
  Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle,
} from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Panel } from "@/components/ui/panel"
import { ErrorState, LoadingState } from "@/components/ui/states"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { Textarea } from "@/components/ui/textarea"
import { api, apiUrl, errorLines } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import { formatDateTime, formatRelative, initials } from "@/lib/format"
import { toastError } from "@/lib/hooks"
import {
  actionKey, CATEGORIES, duration, ESCALATION_LABELS, groupActions, INCIDENT_STATUSES, PENDING_ACTION, RESOLUTIONS, STATUS_LABEL,
  KILL_CHAIN, stageDurations, type IncidentDetail, type IncidentStatus, type ResponseActionRow,
} from "@/lib/incidents"
import type { Verdict } from "@/lib/investigations"
import { cn } from "@/lib/utils"

const STAGE_TIME: Partial<Record<IncidentStatus, keyof IncidentDetail>> = {
  new: "detected_at", acknowledged: "acknowledged_at", containment: "contained_at", recovery: "recovered_at", closed: "closed_at",
}
const ENTRY_TEXT: Record<string, string> = {
  created: "raised the incident", linked: "linked evidence", escalation: "escalated", status_change: "changed the status",
  assignment: "changed the assignee", task_added: "added a task", task_status: "updated a task", note: "added a note",
  evidence: "added evidence", edited: "edited the incident details",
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
  const age = (closed ? Date.parse(inc.closed_at ?? "") : q.dataUpdatedAt) - Date.parse(inc.detected_at) // as of the last refresh

  return (
    <>
      <Button variant="ghost" size="sm" asChild className="mb-2 -ml-2 text-muted-foreground">
        <Link href="/incidents"><ArrowLeft className="size-3.5" /> Incidents</Link>
      </Button>

      {/* ---------------------------------------------------------------- hero */}
      <section className="relative mb-5 overflow-hidden rounded-lg border bg-card" data-testid="incident-hero">
        <div className="relative flex flex-col gap-5 p-6 lg:flex-row lg:items-start">
          <PriorityTile priority={inc.priority} />
          <div className="min-w-0 flex-1">
            <p className="flex items-center gap-2 text-xs text-muted-foreground">
              <span className="font-mono font-medium text-foreground/80">{inc.ref}</span>
              <span aria-hidden className="text-subtle">/</span>
              <span>{CATEGORIES[inc.category]}</span>
            </p>
            <h1 className="mt-1 max-w-4xl text-2xl leading-tight font-semibold tracking-tight text-balance">{inc.title}</h1>
            <div className="mt-3 flex flex-wrap items-center gap-1.5">
              <IncidentStatusBadge status={inc.status} /><SeverityBadge severity={inc.severity} />
              {inc.resolution && <Badge variant="outline">{RESOLUTIONS[inc.resolution]}</Badge>}
              {inc.escalation_level > 0 && <Badge variant="high">Escalated: {inc.escalation_label}</Badge>}
              <span className="ml-1 text-xs text-muted-foreground">
                Raised {formatRelative(inc.created_at)}{inc.created_by && <> by {inc.created_by.name}</>} · {inc.assignee ? <>owned by <span className="text-foreground">{inc.assignee.name}</span></> : "no owner"}
              </span>
            </div>
          </div>
          <div className="flex shrink-0 flex-wrap gap-2">
            <Button variant="outline" asChild><a href={apiUrl(`/incidents/${id}/handover`, { format: "md" })}><Download className="size-4" /> Handover</a></Button>
            {can("incidents.assign") && !closed && inc.assignee?.id !== me.user.id && <Button variant="outline" onClick={() => patch.mutate({ assignee_id: me.user.id })}><UserCheck className="size-4" /> Assign to me</Button>}
            {can("incidents.create") && !closed && inc.escalation_level < 3 && <Button variant="outline" onClick={() => setDialog("escalate")}><ArrowUpRight className="size-4" /> Escalate</Button>}
            {update && <Button onClick={() => setDialog("close")}>Close incident</Button>}
            {closed && can("incidents.update") && <Button variant="outline" onClick={() => move.mutate({ status: "acknowledged", note: "reopened" })}>Reopen</Button>}
          </div>
        </div>
        <SignalStrip inc={inc} age={age} />
      </section>

      <div className="mb-6"><LifecycleCard inc={inc} update={update} next={next} move={move} /></div>

      {/* ---------------------------------------------------------------- body */}
      <div className="grid gap-6 xl:grid-cols-[minmax(0,1fr)_340px]">
        <Tabs defaultValue="overview" className="min-w-0 gap-5">
          <TabsList variant="line" className="h-auto min-h-10 w-full flex-wrap justify-start gap-4 border-b" data-testid="incident-tabs">
            <TabsTrigger value="overview" className="flex-none px-0.5">Overview</TabsTrigger>
            <TabsTrigger value="alerts" className="flex-none px-0.5">Alerts <Count n={inc.alerts.length} /></TabsTrigger>
            <TabsTrigger value="response" className="flex-none px-0.5">Response actions {!inc.response_actions_restricted && <Count n={inc.response_actions_total} />}</TabsTrigger>
            <TabsTrigger value="evidence" className="flex-none px-0.5">Evidence <Count n={inc.evidence.length} /></TabsTrigger>
          </TabsList>

          <TabsContent value="overview" className="flex flex-col gap-5">
            <Panel title="Summary">
              <p className="text-sm leading-relaxed whitespace-pre-wrap">{inc.summary ?? <span className="text-muted-foreground">No summary recorded.</span>}</p>
              {inc.lessons_learned && (
                <div className="mt-4 border-t pt-3">
                  <p className="text-xs font-medium text-muted-foreground">Lessons learned</p>
                  <p className="mt-1 text-sm whitespace-pre-wrap">{inc.lessons_learned}</p>
                </div>
              )}
            </Panel>
            {(inc.kill_chain.steps.length > 0 || inc.mitre_techniques.length > 0) && <AttackProgression inc={inc} />}
            <TasksPanel inc={inc} canEdit={update} onDone={refresh} />
            <Panel title="Linked investigations" actions={inc.investigations_restricted ? undefined : <Count n={inc.investigations.length} />} bodyClassName="p-0">
              {inc.investigations_restricted ? <Empty icon={Search} text="Linked investigations are hidden: viewing them requires the investigation.read permission." />
                : inc.investigations.length === 0 ? <Empty icon={Search} text="No investigation is linked to this incident." /> : (
                <ul className="divide-y">
                  {inc.investigations.map((v) => (
                    <li key={v.id} className="px-4 py-3.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-[11px] text-muted-foreground">{v.ref}</span>
                        <Link href={`/investigations/${v.id}`} className="min-w-0 truncate text-sm font-medium hover:underline">{v.title}</Link>
                        <span className="ml-auto flex gap-1"><InvestigationStatusBadge status={v.status as "open"} /><VerdictBadge verdict={v.verdict as Verdict | null} /></span>
                      </div>
                      {v.conclusion && <p className="mt-1.5 text-xs leading-relaxed text-muted-foreground">{v.conclusion}</p>}
                    </li>
                  ))}
                </ul>
              )}
            </Panel>
          </TabsContent>

          <TabsContent value="alerts">
            <Panel title="Alerts" description="Directly linked or from linked investigations" actions={<Count n={inc.alerts.length} />} bodyClassName="p-0">
              {inc.alerts_restricted ? <Empty icon={AlertTriangle} text="Alerts are hidden: viewing them requires the alerts.read permission." /> : inc.alerts.length === 0 ? <Empty icon={AlertTriangle} text="No alert is linked to this incident." /> : (
                <table className="w-full text-xs">
                  <thead className="border-b bg-muted/30 text-left text-xs text-muted-foreground">
                    <tr><th className="px-4 py-2 font-medium">Severity</th><th className="py-2 font-medium">Alert</th><th className="hidden py-2 font-medium md:table-cell">Asset</th><th className="py-2 font-medium">Status</th><th className="px-4 py-2 text-right font-medium">Event time</th></tr>
                  </thead>
                  <tbody className="divide-y">
                    {inc.alerts.map((a) => (
                      <tr key={a.id} className="hover:bg-muted/30">
                        <td className="px-4 py-2.5"><SeverityBadge severity={a.severity} /></td>
                        <td className="py-2.5 pr-3"><Link href={`/alerts/${a.id}`} className="line-clamp-1 font-medium hover:underline">{a.title}</Link>{!a.direct && <span className="text-[11px] text-subtle">via investigation</span>}</td>
                        <td className="hidden py-2.5 pr-3 font-mono text-muted-foreground md:table-cell">{a.asset ?? "—"}</td>
                        <td className="py-2.5"><AlertStatusBadge status={a.status} /></td>
                        <td className="px-4 py-2.5 text-right whitespace-nowrap text-muted-foreground tabular" title={formatDateTime(a.event_time)}>{formatRelative(a.event_time)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </Panel>
          </TabsContent>

          <TabsContent value="response">
            <ResponseActions inc={inc} />
          </TabsContent>

          <TabsContent value="evidence">
            <EvidencePanel inc={inc} canAdd={update} onDone={refresh} />
          </TabsContent>
        </Tabs>

        <aside className="flex flex-col gap-5">
          {inc.sla && (
            <Panel title="Service levels" description={`${inc.priority} targets, from when it was opened`}>
              <SlaTargets sla={inc.sla} />
            </Panel>
          )}
          <DetailsPanel inc={inc} />
          <EntitiesPanel inc={inc} />
          <ActivityPanel inc={inc} canNote={update} onDone={refresh} />
        </aside>
      </div>
      {dialog === "close" && <CloseDialog id={id} openTasks={inc.open_tasks} onClose={() => setDialog(null)} onDone={refresh} />}
      {dialog === "escalate" && <EscalateDialog id={id} level={inc.escalation_level} onClose={() => setDialog(null)} onDone={refresh} />}
    </>
  )
}

// ------------------------------------------------------------------ visual building blocks

const PRIORITY_TONE = {
  P1: { text: "text-sev-critical", bg: "bg-sev-critical", soft: "bg-sev-critical/10 border-sev-critical/30", label: "Critical" },
  P2: { text: "text-sev-high", bg: "bg-sev-high", soft: "bg-sev-high/10 border-sev-high/30", label: "High" },
  P3: { text: "text-sev-medium", bg: "bg-sev-medium", soft: "bg-sev-medium/10 border-sev-medium/30", label: "Medium" },
  P4: { text: "text-sev-info", bg: "bg-sev-info", soft: "bg-sev-info/10 border-sev-info/30", label: "Low" },
} as const
const SEV_ORDER = ["critical", "high", "medium", "low", "info"] as const
const SEV_BG: Record<string, string> = {
  critical: "bg-sev-critical", high: "bg-sev-high", medium: "bg-sev-medium", low: "bg-sev-low", info: "bg-sev-info",
}
const STAGE_BG: Record<IncidentStatus, string> = {
  new: "bg-primary", acknowledged: "bg-primary/75", containment: "bg-primary/55", eradication: "bg-primary/40",
  recovery: "bg-primary/25", closed: "bg-primary",
}

function PriorityTile({ priority }: { priority: IncidentDetail["priority"] }) {
  const t = PRIORITY_TONE[priority]
  return (
    <div className={cn("flex size-[72px] shrink-0 flex-col items-center justify-center rounded-lg border", t.soft)} aria-label={`Priority ${priority}`}>
      <span className={cn("font-mono text-2xl leading-none font-bold", t.text)}>{priority}</span>
      <span className={cn("mt-1 text-xs font-medium capitalize", t.text)}>{t.label}</span>
    </div>
  )
}

/** A header metric with a small visual that carries data (never decoration). */
function Signal({ label, value, sub, children }: { label: string; value: ReactNode; sub?: ReactNode; children?: ReactNode }) {
  return (
    <div className="flex min-w-0 flex-col gap-2 px-5 py-4">
      <p className="text-xs font-medium text-muted-foreground">{label}</p>
      <p className="text-2xl leading-none font-semibold tabular">{value}</p>
      {children}
      {sub && <p className="truncate text-[11px] text-muted-foreground">{sub}</p>}
    </div>
  )
}

function StackBar({ parts }: { parts: { key: string; n: number; className: string; label: string }[] }) {
  const total = parts.reduce((a, p) => a + p.n, 0)
  if (!total) return <div className="h-1.5 rounded-full bg-muted" />
  return (
    <div className="flex h-1.5 gap-px overflow-hidden rounded-full bg-muted" role="img"
      aria-label={parts.filter((p) => p.n).map((p) => `${p.n} ${p.label}`).join(", ")}>
      {parts.filter((p) => p.n).map((p) => (
        <span key={p.key} className={p.className} style={{ width: `${Math.max(3, (p.n / total) * 100)}%` }} title={`${p.n.toLocaleString()} ${p.label}`} />
      ))}
    </div>
  )
}

function SignalStrip({ inc, age }: { inc: IncidentDetail; age: number }) {
  const bySev = SEV_ORDER.map((s) => ({ key: s, n: inc.alerts.filter((a) => a.severity === s).length, className: SEV_BG[s], label: s }))
  const types = [...new Set(inc.entities.map((e) => e.type))]
  const count = (k: string) => inc.response_action_groups.reduce((a, g) => a + (g.by_status[k] ?? 0), 0)
  const ok = count("succeeded"), failed = count("failed")
  const tasks = inc.tasks.filter((t) => t.status !== "cancelled")
  const done = tasks.filter((t) => t.status === "done").length
  return (
    <div className="grid grid-cols-2 divide-x divide-y border-t md:grid-cols-5 md:divide-y-0" data-testid="incident-signals">
      <Signal label="Alerts" value={inc.alerts.length} sub={bySev.filter((s) => s.n).map((s) => `${s.n} ${s.key}`).join(" · ") || "none linked"}>
        <StackBar parts={bySev} />
      </Signal>
      <Signal label="Entities" value={inc.entities.length} sub={types.map((t) => `${inc.entities.filter((e) => e.type === t).length} ${t}`).join(" · ") || "none"} />
      {inc.response_actions_restricted ? <Signal label="Response" value="—" sub="requires a response permission" /> : <Signal label="Response" value={<>{ok}<span className="text-sm font-medium text-muted-foreground"> succeeded</span></>}
        sub={inc.response_actions_total ? `${failed.toLocaleString()} failed of ${inc.response_actions_total.toLocaleString()} attempts` : "no action requested"}>
        <StackBar parts={[{ key: "ok", n: ok, className: "bg-sev-low", label: "succeeded" }, { key: "failed", n: failed, className: "bg-sev-critical", label: "failed" },
          { key: "other", n: Math.max(0, inc.response_actions_total - ok - failed), className: "bg-sev-medium", label: "pending or other" }]} />
      </Signal>}
      <Signal label="Tasks" value={<>{done}<span className="text-sm font-medium text-muted-foreground">/{tasks.length}</span></>} sub={tasks.length ? `${tasks.length - done} open` : "no task yet"}>
        <div className="h-1.5 overflow-hidden rounded-full bg-muted"><div className="h-full rounded-full bg-primary" style={{ width: `${tasks.length ? (done / tasks.length) * 100 : 0}%` }} /></div>
      </Signal>
      <Signal label={inc.status === "closed" ? "Closed after" : "Open for"} value={Number.isFinite(age) ? duration(Math.max(0, age / 1000)) : "—"}
        sub={`since ${shortDate(inc.detected_at)}`} />
    </div>
  )
}

function LifecycleCard({ inc, update, next, move }: {
  inc: IncidentDetail; update: boolean; next: readonly IncidentStatus[]; move: { isPending: boolean; mutate: (b: object) => void }
}) {
  const idx = INCIDENT_STATUSES.indexOf(inc.status)
  const end = inc.closed_at ? Date.parse(inc.closed_at) : Date.parse(inc.updated_at ?? inc.created_at)
  const marks = INCIDENT_STATUSES.map((s) => ({ stage: s, at: STAGE_TIME[s] ? (inc[STAGE_TIME[s]!] as string | null) : null }))
  const spans = stageDurations(marks, end).filter((x) => x.stage !== "closed") // closed is the end, not a stage spent
  const total = spans.reduce((a, s) => a + s.seconds, 0)
  const longest = spans.reduce<(typeof spans)[number] | null>((a, s) => (!a || s.seconds > a.seconds ? s : a), null)
  const metrics: [string, number | null][] = [
    ["Time to acknowledge", inc.metrics.time_to_acknowledge],
    ["Time to contain", inc.metrics.time_to_contain],
    ["Time to recover", inc.metrics.time_to_recover],
    ["Time to close", inc.metrics.time_to_close],
  ]
  return (
    <section className="rounded-lg border bg-card">
      <div className="flex items-center justify-between gap-3 border-b px-5 py-3">
        <h2 className="text-[13.5px] font-semibold tracking-tight">Lifecycle</h2>
        {longest && total > 0 && (
          <p className="text-xs text-muted-foreground">Longest stage: <span className="font-medium text-foreground">{STATUS_LABEL[longest.stage]}</span> · {span(longest.seconds)}</p>
        )}
      </div>
      <ol className="grid grid-cols-3 gap-y-6 px-5 pt-5 sm:grid-cols-6" data-testid="lifecycle" aria-label="Lifecycle">
        {INCIDENT_STATUSES.map((s, i) => {
          const at = marks[i].at
          const reached = i <= idx
          const current = i === idx
          return (
            <li key={s} aria-current={current ? "step" : undefined} className="relative flex flex-col items-start pr-3">
              {i < INCIDENT_STATUSES.length - 1 && (
                <span aria-hidden className={cn("absolute top-[11px] right-0 left-7 hidden h-0.5 rounded-full sm:block", i < idx ? "bg-primary" : "bg-border")} />
              )}
              <span className={cn(
                "relative flex size-6 items-center justify-center rounded-full text-white",
                reached ? "bg-primary" : "border-2 border-border bg-card",
                current && "ring-4 ring-primary/20",
              )}>
                {reached && (current ? <span className="size-2 rounded-full bg-white" /> : <Check className="size-3.5" strokeWidth={3} aria-hidden />)}
              </span>
              <p className={cn("mt-2.5 text-xs font-semibold", !reached && "font-medium text-subtle")}>{STATUS_LABEL[s]}</p>
              <p className="mt-0.5 text-[11px] text-muted-foreground tabular" title={at ? formatDateTime(at) : undefined}>
                {at ? shortDate(at) : reached ? "Reached" : "Pending"}
              </p>
              {update && next.includes(s) && <Button size="xs" variant="outline" className="mt-2" disabled={move.isPending} onClick={() => move.mutate({ status: s })}>Move here</Button>}
            </li>
          )
        })}
      </ol>
      {total > 0 && (
        <div className="px-5 pt-5 pb-4">
          <p className="mb-1.5 text-xs font-medium text-muted-foreground">Time in each stage</p>
          <div className="flex h-2.5 gap-0.5 overflow-hidden rounded-full" role="img" aria-label={spans.map((s) => `${STATUS_LABEL[s.stage]} ${span(s.seconds)}`).join(", ")}>
            {spans.map((s) => (
              <span key={s.stage} className={cn("h-full", STAGE_BG[s.stage])} style={{ width: `${Math.max(1.5, (s.seconds / total) * 100)}%` }} title={`${STATUS_LABEL[s.stage]}: ${span(s.seconds)}`} />
            ))}
          </div>
          <ul className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-muted-foreground">
            {spans.filter((s) => s.seconds > 0).map((s) => (
              <li key={s.stage} className="inline-flex items-center gap-1.5"><span className={cn("size-2 rounded-sm", STAGE_BG[s.stage])} />{STATUS_LABEL[s.stage]} <span className="font-medium text-foreground tabular">{span(s.seconds)}</span></li>
            ))}
          </ul>
        </div>
      )}
      <dl className="grid grid-cols-2 border-t sm:grid-cols-4">
        {metrics.map(([label, v], i) => (
          <div key={label} className={cn("px-5 py-3.5", i > 0 && "sm:border-l", i % 2 === 1 && "border-l", i > 1 && "border-t sm:border-t-0")}>
            <dt className="text-xs font-medium text-muted-foreground">{label}</dt>
            <dd className={cn("mt-1 text-xl leading-none font-semibold tabular", v == null && "text-subtle")}>{duration(v)}</dd>
          </div>
        ))}
      </dl>
      <p className="border-t px-5 py-2 text-[11px] text-subtle">Measured from the earliest linked evidence, {formatDateTime(inc.detected_at)}.</p>
    </section>
  )
}

function AttackProgression({ inc }: { inc: IncidentDetail }) {
  const seen = new Map(inc.kill_chain.steps.map((s, i) => [s.tactic, { ...s, order: i + 1 }]))
  return (
    <Panel
      title="Attack progression"
      description="MITRE ATT&CK tactics of the linked alerts, numbered in order of first appearance"
      actions={seen.size > 0 && <span className="text-xs text-muted-foreground"><span className="font-semibold text-foreground">{seen.size}</span> of {KILL_CHAIN.length} tactics</span>}
    >
      <ol className="grid grid-cols-2 gap-1.5 sm:grid-cols-4 lg:grid-cols-7" data-testid="kill-chain">
        {KILL_CHAIN.map((t) => {
          const s = seen.get(t)
          return (
            <li key={t} title={s ? `First seen ${formatDateTime(s.first_seen)} · ${s.alert_ids.length} alert(s)` : "Not observed"}
              className={cn("relative flex min-h-14 flex-col justify-between rounded-md border px-2 py-1.5",
                s ? "border-sev-high/40 bg-sev-high/10" : "border-dashed bg-transparent opacity-60")}>
              <span className={cn("text-[11px] leading-tight font-medium", s ? "text-foreground" : "text-subtle")}>{tacticLabel(t)}</span>
              {s ? (
                <span className="mt-1 flex items-center justify-between gap-1 text-[10px] text-muted-foreground">
                  <span className="tabular">{shortDate(s.first_seen)}</span>
                  <span className="flex size-4 items-center justify-center rounded-full bg-sev-high text-[9px] font-bold text-white">{s.order}</span>
                </span>
              ) : <span className="mt-1 text-[10px] text-subtle">—</span>}
            </li>
          )
        })}
      </ol>
      {inc.mitre_techniques.length > 0 && (
        <p className="mt-3 flex flex-wrap items-center gap-1 text-xs">
          <span className="mr-1 text-muted-foreground">Techniques</span>
          {inc.mitre_techniques.map((t) => <Badge key={t} variant="outline" className="font-mono">{t}</Badge>)}
        </p>
      )}
      <p className="mt-2 text-[11px] text-subtle">{inc.kill_chain.note}</p>
    </Panel>
  )
}

/** Stage length; very short stages read "<1m" rather than a misleading "0m". */
function span(seconds: number): string {
  return seconds < 60 ? "<1m" : duration(seconds)
}

function tacticLabel(t: string): string {
  return t.replace(/\b\w/g, (c) => c.toUpperCase()).replace(/ And /g, " and ")
}

function shortDate(iso: string): string {
  return new Date(iso).toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" })
}

function DetailsPanel({ inc }: { inc: IncidentDetail }) {
  const rows: [string, ReactNode][] = [
    ["Status", <IncidentStatusBadge key="s" status={inc.status} />],
    ["Priority", <PriorityBadge key="p" priority={inc.priority} />],
    ["Severity", <SeverityBadge key="v" severity={inc.severity} />],
    ["Category", CATEGORIES[inc.category]],
    ["Assignee", inc.assignee ? (
      <span key="a" className="inline-flex items-center gap-1.5">
        <span className="flex size-5 items-center justify-center rounded-full bg-muted text-[9px] font-semibold">{initials(inc.assignee.name)}</span>{inc.assignee.name}
      </span>
    ) : <span key="a" className="text-subtle">Unassigned</span>],
    ["Raised by", inc.created_by?.name ?? "System"],
    ["Created", <span key="c" title={formatDateTime(inc.created_at)}>{shortDate(inc.created_at)}</span>],
    ["Detected", <span key="d" title={formatDateTime(inc.detected_at)}>{shortDate(inc.detected_at)}</span>],
    ["Escalation", ESCALATION_LABELS[inc.escalation_level] ?? inc.escalation_label],
    ["Resolution", inc.resolution ? RESOLUTIONS[inc.resolution] : <span key="r" className="text-subtle">—</span>],
  ]
  return (
    <Panel title="Details" bodyClassName="px-4 py-1">
      <dl className="divide-y text-xs">
        {rows.map(([k, v]) => (
          <div key={k} className="grid grid-cols-[96px_minmax(0,1fr)] items-center gap-3 py-2">
            <dt className="text-muted-foreground">{k}</dt><dd className="min-w-0 truncate font-medium">{v}</dd>
          </div>
        ))}
      </dl>
    </Panel>
  )
}

function Count({ n }: { n: number }) {
  return <span className="rounded-md bg-muted px-1.5 py-px text-[10.5px] font-medium text-muted-foreground tabular">{n.toLocaleString()}</span>
}

function Empty({ icon: Icon, text }: { icon: LucideIcon; text: string }) {
  return (
    <p className="flex items-center gap-2 px-4 py-4 text-xs text-muted-foreground">
      <Icon className="size-3.5 shrink-0 text-subtle" aria-hidden />{text}
    </p>
  )
}

const ENTITY_ORDER = ["host", "ip", "user", "process", "file", "domain", "url", "hash"]

function EntitiesPanel({ inc }: { inc: IncidentDetail }) {
  const groups = useMemo(() => {
    const m = new Map<string, IncidentDetail["entities"]>()
    for (const e of inc.entities) m.set(e.type, [...(m.get(e.type) ?? []), e])
    return [...m.entries()].sort(([a], [b]) => (ENTITY_ORDER.indexOf(a) + 99) % 99 - (ENTITY_ORDER.indexOf(b) + 99) % 99)
  }, [inc.entities])
  return (
    <Panel title="Affected entities" description="Open one in the attack graph">
      {inc.entities.length === 0 ? <p className="text-xs text-muted-foreground">None registered for the linked alerts.</p> : (
        <div className="flex flex-col gap-3">
          {groups.map(([type, items]) => (
            <div key={type}>
              <p className="mb-1 text-xs font-medium text-muted-foreground">{type} · {items.length}</p>
              <div className="flex flex-wrap gap-1">{items.map((e) => (
                <Link key={e.id} href={`/attack-graph?entity=${e.id}&hours=72`}>
                  <Badge variant="outline" className="font-mono hover:bg-muted">{e.value}<span className="text-subtle">×{e.alerts}</span></Badge>
                </Link>
              ))}</div>
            </div>
          ))}
        </div>
      )}
    </Panel>
  )
}

const ACTION_VARIANT: Record<string, "success" | "critical" | "warning" | "outline"> = {
  succeeded: "success", failed: "critical", requested: "warning", approved: "warning", executing: "warning",
}
type ActionFilter = "all" | "succeeded" | "failed" | "pending"

function actionLabel(capability: string): string {
  const [, verb = capability] = capability.split(".")
  const t = verb.replace(/_/g, " ").replace(/\bip\b/, "IP").replace(/\burl\b/, "URL")
  return t.charAt(0).toUpperCase() + t.slice(1)
}

function ResponseActions({ inc }: { inc: IncidentDetail }) {
  const [filter, setFilter] = useState<ActionFilter>("all")
  const [open, setOpen] = useState<string | null>(null)
  const isPending = (st: string) => (PENDING_ACTION as readonly string[]).includes(st)
  // the API sends the newest attempts of each group plus every group's totals
  const groups = useMemo(() => {
    const shown = new Map(groupActions(inc.response_actions).map((g) => [g.key, g]))
    return inc.response_action_groups
      .map((t) => {
        const g = shown.get(actionKey(t))
        if (!g) return null
        const n = (k: ActionFilter) => Object.entries(t.by_status)
          .filter(([st]) => (k === "pending" ? isPending(st) : st === k)).reduce((x, [, c]) => x + c, 0)
        return { ...g, total: Object.values(t.by_status).reduce((x, c) => x + c, 0), failed: n("failed"), succeeded: n("succeeded"), pending: n("pending") }
      })
      .filter((g) => g !== null)
      .sort((x, y) => y.latest.created_at.localeCompare(x.latest.created_at))
  }, [inc.response_actions, inc.response_action_groups])
  const sum = (k: "failed" | "succeeded" | "pending") => groups.reduce((x, g) => x + g[k], 0)
  const visible = filter === "all" ? groups : groups.filter((g) => g[filter] > 0)

  if (inc.response_actions_restricted) {
    return <Panel title="Response actions"><Empty icon={Zap} text="Response actions are hidden: viewing them requires a response permission (request, approve or execute)." /></Panel>
  }
  if (groups.length === 0) {
    return <Panel title="Response actions"><Empty icon={Zap} text="No response action was requested for this incident's alerts." /></Panel>
  }
  const chips: [ActionFilter, string, number][] = [
    ["all", "All", inc.response_actions_total], ["succeeded", "Succeeded", sum("succeeded")], ["failed", "Failed", sum("failed")], ["pending", "Pending", sum("pending")],
  ]
  return (
    <Panel
      title="Response actions"
      description="Actions on this incident's alerts, grouped by action and target: who requested, approved and executed them."
      bodyClassName="p-0"
    >
      <div className="flex flex-wrap items-center gap-2 border-b px-4 py-3">
        {chips.map(([k, label, n]) => (
          <button key={k} type="button" onClick={() => setFilter(k)} aria-pressed={filter === k}
            className={cn("inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-medium transition-colors",
              filter === k ? "border-primary bg-primary/10 text-primary" : "text-muted-foreground hover:bg-muted")}>
            {k !== "all" && <span className={cn("size-1.5 rounded-full", k === "succeeded" ? "bg-sev-low" : k === "failed" ? "bg-sev-critical" : "bg-sev-medium")} />}
            {label} <span className="tabular">{n.toLocaleString()}</span>
          </button>
        ))}
        <span className="ml-auto text-[11px] text-subtle">{groups.length} distinct action{groups.length === 1 ? "" : "s"}</span>
      </div>
      {visible.length === 0 ? <Empty icon={Zap} text="No action with this status." /> : (
        <ul className="divide-y" data-testid="approval-history">
          {visible.map((g) => (
            <ActionGroup key={g.key} group={g} expanded={open === g.key} onToggle={() => setOpen(open === g.key ? null : g.key)} />
          ))}
        </ul>
      )}
    </Panel>
  )
}

function ActionGroup({ group: g, expanded, onToggle }: {
  group: ReturnType<typeof groupActions>[number] & { total: number }; expanded: boolean; onToggle: () => void
}) {
  const [shown, setShown] = useState(10)
  const l = g.latest
  return (
    <li>
      <button type="button" onClick={onToggle} aria-expanded={expanded}
        className="flex w-full items-center gap-3 px-4 py-3 text-left text-xs hover:bg-muted/40">
        <span aria-hidden className={cn("size-2 shrink-0 rounded-full",
          l.status === "succeeded" ? "bg-sev-low" : l.status === "failed" ? "bg-sev-critical" : "bg-sev-medium")} />
        <div className="min-w-0 flex-1">
          <p className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
            <span className="text-sm font-semibold">{actionLabel(g.capability)}</span>
            <span className="font-mono text-[12px]">{g.target}</span>
            <span className="text-subtle">on {g.connector}</span>
          </p>
          <p className="mt-0.5 text-[11px] text-subtle">
            Last {formatRelative(l.created_at)} by {l.requested_by}
            {g.total > 1 && <> · <span className="font-medium text-muted-foreground">{g.total.toLocaleString()} attempts</span>{g.failed > 0 && <span className="text-sev-critical"> ({g.failed.toLocaleString()} failed)</span>}</>}
          </p>
        </div>
        <Badge variant={ACTION_VARIANT[l.status] ?? "outline"}>{l.status}</Badge>
        <ChevronDown className={cn("size-4 shrink-0 text-subtle transition-transform", expanded && "rotate-180")} aria-hidden />
      </button>
      {expanded && (
        <div className="border-t bg-muted/20 px-4 py-3">
          <dl className="mb-3 grid gap-x-6 gap-y-1 text-xs sm:grid-cols-[110px_minmax(0,1fr)]">
            <dt className="text-muted-foreground">Reason</dt><dd>{l.reason}</dd>
            {l.reviewed_by && <><dt className="text-muted-foreground">Approval</dt><dd>{l.reviewed_by}{l.review_note && <span className="text-muted-foreground"> · {l.review_note}</span>}</dd></>}
            <dt className="text-muted-foreground">Payload</dt><dd className="flex items-center gap-1 font-mono text-[11px] text-muted-foreground"><Fingerprint className="size-3" aria-hidden />SHA-256 {l.plan_sha256.slice(0, 24)}…</dd>
          </dl>
          <div className="overflow-hidden rounded-lg border bg-card">
            <table className="w-full text-xs">
              <thead className="border-b bg-muted/30 text-left text-xs text-muted-foreground">
                <tr><th className="px-3 py-1.5 font-medium">Requested</th><th className="py-1.5 font-medium">Status</th><th className="hidden py-1.5 font-medium sm:table-cell">By</th><th className="px-3 py-1.5 font-medium">Outcome</th></tr>
              </thead>
              <tbody className="divide-y">
                {g.attempts.slice(0, shown).map((a) => <Attempt key={a.id} a={a} />)}
              </tbody>
            </table>
          </div>
          <div className="mt-2 flex items-center gap-3">
            {g.attempts.length > shown && (
              <Button size="xs" variant="ghost" onClick={() => setShown((n) => n + 15)}>Show {Math.min(15, g.attempts.length - shown)} more</Button>
            )}
            {g.total > g.attempts.length && shown >= g.attempts.length && (
              <span className="text-[11px] text-subtle">Newest {g.attempts.length} of {g.total.toLocaleString()} attempts shown; all are in the audit log.</span>
            )}
          </div>
        </div>
      )}
    </li>
  )
}

function Attempt({ a }: { a: ResponseActionRow }) {
  const outcome = a.error ?? (a.status === "succeeded" ? `Executed${a.executed_by ? ` by ${a.executed_by}` : ""}` : a.status === "requested" ? "Waiting for approval" : "—")
  return (
    <tr title={`payload SHA-256 ${a.plan_sha256}`}>
      <td className="px-3 py-1.5 whitespace-nowrap text-muted-foreground tabular">{formatDateTime(a.created_at)}</td>
      <td className="py-1.5"><Badge variant={ACTION_VARIANT[a.status] ?? "outline"}>{a.status}</Badge></td>
      <td className="hidden max-w-40 truncate py-1.5 text-muted-foreground sm:table-cell">{a.requested_by}</td>
      <td className={cn("max-w-0 truncate px-3 py-1.5", a.error ? "text-sev-critical" : "text-muted-foreground")} title={outcome}>{outcome}</td>
    </tr>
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
  const active = inc.tasks.filter((t) => t.status !== "cancelled")
  const done = active.filter((t) => t.status === "done").length
  const pct = active.length ? Math.round((done / active.length) * 100) : 0
  return (
    <Panel
      title="Response tasks"
      description="Containment, eradication and recovery actions. Tracking only; nothing is executed automatically."
      actions={active.length > 0 && <span className="text-xs font-medium text-muted-foreground tabular">{done}/{active.length} done</span>}
    >
      {active.length > 0 && (
        <div className="mb-3 h-1.5 overflow-hidden rounded-full bg-muted" role="progressbar" aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100} aria-label="Tasks done">
          <div className="h-full rounded-full bg-primary transition-[width]" style={{ width: `${pct}%` }} />
        </div>
      )}
      {inc.tasks.length === 0 ? <Empty icon={ListChecks} text="No tasks yet. Add the containment, eradication and recovery steps to track them here." /> : (
        <ul className="flex flex-col gap-1.5" data-testid="tasks">
          {inc.tasks.map((t) => (
            <li key={t.id} className="flex items-center gap-2 rounded-md border px-3 py-2 text-xs">
              {t.status === "done" ? <Check className="size-4 text-sev-low" /> : t.status === "cancelled" ? <X className="size-4 text-subtle" /> : <span className="size-4 rounded border-2" aria-hidden />}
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

const ENTRY_ICON: Record<string, LucideIcon> = {
  created: Siren, linked: Search, escalation: ArrowUpRight, status_change: Activity, assignment: UserRound,
  task_added: ListChecks, task_status: Check, note: MessageSquarePlus, evidence: FileLock2,
}

function ActivityPanel({ inc, canNote, onDone }: { inc: IncidentDetail; canNote: boolean; onDone: () => void }) {
  const [body, setBody] = useState("")
  const add = useMutation({
    mutationFn: () => api(`/incidents/${inc.id}/notes`, { method: "POST", body: { body } }),
    onSuccess: () => { setBody(""); onDone() },
    onError: (e) => toastError(e),
  })
  return (
    <Panel title="Activity" description={`${inc.entries.length} entr${inc.entries.length === 1 ? "y" : "ies"}, newest first`}>
      {canNote && (
        <form className="mb-4 flex flex-col gap-2" onSubmit={(e) => { e.preventDefault(); if (body.trim()) add.mutate() }}>
          <Textarea aria-label="Add a note" rows={2} className="text-xs" placeholder="Actions taken, decisions, hand-over notes…" value={body} onChange={(e) => setBody(e.target.value)} />
          <Button size="sm" type="submit" className="self-end" disabled={!body.trim() || add.isPending}>Add note</Button>
        </form>
      )}
      <ol className="max-h-[560px] overflow-y-auto" data-testid="activity">
        {[...inc.entries].reverse().map((e, i, all) => {
          const Icon = ENTRY_ICON[e.kind] ?? Activity
          return (
            <li key={e.id} className="relative flex gap-3 pb-4 text-xs">
              {i < all.length - 1 && <span aria-hidden className="absolute top-7 bottom-0 left-[13px] w-px bg-border" />}
              <span className="relative flex size-7 shrink-0 items-center justify-center rounded-full border bg-background"><Icon className="size-3.5 text-subtle" aria-hidden /></span>
              <div className="min-w-0 pt-1">
                <p className="text-subtle"><span className="font-medium text-foreground">{e.author?.name ?? "System"}</span> {ENTRY_TEXT[e.kind] ?? e.kind}
                  {e.kind === "status_change" && <> to <span className="font-medium text-foreground">{STATUS_LABEL[e.data.after as IncidentStatus] ?? String(e.data.after)}</span>{e.data.resolution ? ` (${String(e.data.resolution)})` : ""}</>}
                  {e.kind === "escalation" && <> to {String(e.data.after)}</>}
                  {e.kind === "task_status" && <> to {String(e.data.status)}</>}
                </p>
                <p className="text-[10.5px] text-subtle" title={formatDateTime(e.created_at)}>{formatRelative(e.created_at)}</p>
                {e.body && <p className="mt-1 rounded-md bg-muted/50 px-2 py-1.5 whitespace-pre-wrap">{e.body}</p>}
              </div>
            </li>
          )
        })}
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
      {inc.evidence.length === 0 && !canAdd && <Empty icon={FileLock2} text="No evidence attached." />}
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
