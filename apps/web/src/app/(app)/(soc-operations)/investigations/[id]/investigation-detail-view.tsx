"use client"

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import Link from "next/link"
import { useParams } from "next/navigation"
import {
  AlertTriangle, ArrowLeft, Bot, CheckCircle2, CircleHelp, ClipboardList, Crosshair, FileText, GitBranch, History,
  Lightbulb, ListChecks, Loader2, MessageSquare, Microscope, Play, Scale, Send, ShieldAlert, ShieldCheck, ShieldX,
  Siren, Sparkles, Trash2, UserCheck, Zap,
} from "lucide-react"
import { useState, type FormEvent, type ReactNode } from "react"
import { toast } from "sonner"

import { AlertStatusBadge, SeverityBadge } from "@/components/soc-operations/alerts/severity-badge"
import { FormError } from "@/components/auth/form-bits"
import { CreateIncidentDialog, IncidentStatusBadge } from "@/components/soc-operations/incidents/incident-ui"
import { InvestigationStatusBadge, VerdictBadge } from "@/components/soc-operations/investigations/badges"
import { AI_ASSESSMENT, AIReport, Clamp, type AIReportData } from "@/components/ai-intelligence/ai-report"
import { EvidenceRefs, type AIStepOutput } from "@/components/ai-intelligence/orchestration/ai-output"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import {
  Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle,
} from "@/components/ui/dialog"
import { Panel } from "@/components/ui/panel"
import { ErrorState, LoadingState } from "@/components/ui/states"
import { Textarea } from "@/components/ui/textarea"
import { api, errorLines } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import { formatDateTime, formatRelative } from "@/lib/format"
import { toastError } from "@/lib/hooks"
import type { Incident } from "@/lib/incidents"
import { STATUS_LABEL, VERDICT_LABEL, type InvestigationDetail, type InvestigationEntry, type Verdict } from "@/lib/investigations"
import type { Page } from "@/lib/types"
import { cn } from "@/lib/utils"

type AnalysisData = AIReportData
type CopilotData = AIStepOutput & { evidence_ids?: string[]; confidence?: string; limitations?: string[]; follow_up_questions?: string[] }

const ENTRY_TEXT: Partial<Record<InvestigationEntry["kind"], string>> = {
  created: "created the investigation", alert_added: "linked alerts", alert_removed: "removed an alert",
  status_change: "changed the status", assignment: "changed the assignee", conclusion: "concluded the investigation",
  ai_analysis: "AI analysis completed",
}
const VERDICT_TONE: Record<Verdict, string> = {
  true_positive: "text-sev-critical", false_positive: "text-emerald-500", benign: "text-emerald-500", inconclusive: "text-sev-medium",
}
const BAND_TONE: Record<string, string> = { critical: "text-sev-critical", high: "text-sev-high", medium: "text-sev-medium", low: "text-emerald-500" }
const SEV_BAR: Record<string, string> = { critical: "bg-sev-critical", high: "bg-sev-high", medium: "bg-sev-medium", low: "bg-sev-low", informational: "bg-muted-foreground" }
const DECISIONS: { v: Verdict; icon: typeof ShieldAlert; cls: string }[] = [
  { v: "true_positive", icon: ShieldAlert, cls: "border-sev-critical/50 text-sev-critical hover:bg-sev-critical/10" },
  { v: "false_positive", icon: ShieldX, cls: "border-emerald-500/50 text-emerald-500 hover:bg-emerald-500/10" },
  { v: "benign", icon: ShieldCheck, cls: "hover:bg-muted" },
  { v: "inconclusive", icon: CircleHelp, cls: "hover:bg-muted" },
]

export function InvestigationDetailView() {
  const { id } = useParams<{ id: string }>()
  const { can, me } = useAuth()
  const user = me.user
  const qc = useQueryClient()
  const [concluding, setConcluding] = useState<Verdict | null | false>(false)
  const [raising, setRaising] = useState(false)
  const incidents = useQuery({
    queryKey: ["incidents", "for-investigation", id],
    queryFn: () => api<Page<Incident>>("/incidents", { query: { investigation_id: id, page_size: 10 } }),
    enabled: can("incidents.read"),
  })
  const q = useQuery({
    queryKey: ["investigations", id],
    queryFn: () => api<InvestigationDetail>(`/investigations/${id}`),
    refetchInterval: (query) => (query.state.data?.ai_jobs.some((j) => j.status === "queued" || j.status === "running") ? 3_000 : 20_000),
  })
  const refresh = () => { void qc.invalidateQueries({ queryKey: ["investigations"] }); void qc.invalidateQueries({ queryKey: ["alerts"] }) }
  const patch = useMutation({
    mutationFn: (body: object) => api(`/investigations/${id}`, { method: "PATCH", body }),
    onSuccess: () => { refresh(); toast.success("Investigation updated") },
    onError: (e) => toastError(e),
  })
  const runAI = useMutation({
    mutationFn: () => api(`/investigations/${id}/analyses`, { method: "POST" }),
    onSuccess: () => { refresh(); toast.success("AI analysis queued; the worker runs it in the background") },
    onError: (e) => toastError(e),
  })
  const removeAlert = useMutation({
    mutationFn: (alertId: string) => api(`/investigations/${id}/alerts/${alertId}`, { method: "DELETE" }),
    onSuccess: () => { refresh(); toast.success("Alert removed from the investigation") },
    onError: (e) => toastError(e),
  })

  if (q.isPending) return <LoadingState />
  if (q.isError) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />
  const inv = q.data
  const edit = can("investigation.execute") && inv.status !== "closed"
  const ai = edit && can("ai.execute")
  const analyses = inv.entries.filter((e) => e.kind === "ai_analysis")
  const latest = analyses.at(-1)
  const d = (latest?.data ?? null) as AnalysisData | null
  const analysisJob = inv.ai_jobs.find((j) => j.kind === "analysis")
  const analysisBusy = !!analysisJob && (analysisJob.status === "queued" || analysisJob.status === "running")
  const activity = inv.entries.filter((e) => e.kind !== "copilot_question" && e.kind !== "copilot_answer")
  const aiAssess = d?.assessment ? AI_ASSESSMENT[d.assessment] : undefined
  const confidence = d?.report?.confidence
  const concluded = !!inv.verdict
  const byAI = concluded && inv.verdict_source === "ai"
  const aiVerdict = (d?.verdict && d.verdict !== "inconclusive" ? d.verdict : null) as Verdict | null
  const decide = edit && (inv.status === "open" || inv.status === "in_progress")
  const assets = new Set(inv.alerts.map((a) => a.asset).filter(Boolean)).size

  return (
    <div className="flex flex-col gap-4">
      <div className="flex items-center gap-3 text-xs text-muted-foreground">
        <Button variant="ghost" size="sm" asChild className="-ml-2 text-muted-foreground"><Link href="/investigations"><ArrowLeft className="size-3.5" /> Case Management</Link></Button>
        <span className="font-mono">{inv.ref}</span>
      </div>

      {/* Header: identity of the case and its risk score */}
      <section className="relative overflow-hidden rounded-lg border bg-card" data-testid="investigation-header">
        <span className={cn("absolute inset-y-0 left-0 w-1", SEV_BAR[inv.severity] ?? "bg-muted")} aria-hidden />
        <div className="flex flex-wrap items-center gap-4 py-4 pr-5 pl-6">
          <div className="flex size-10 shrink-0 items-center justify-center rounded-md border bg-background"><Microscope className="size-5 text-muted-foreground" /></div>
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-1.5"><InvestigationStatusBadge status={inv.status} /><SeverityBadge severity={inv.severity} /><VerdictBadge verdict={inv.verdict} /></div>
            <h1 className="mt-1.5 text-lg leading-snug font-semibold">{inv.title}</h1>
            <p className="mt-0.5 text-xs text-muted-foreground">
              {inv.alerts.length} alert{inv.alerts.length === 1 ? "" : "s"} · {assets} asset{assets === 1 ? "" : "s"} · opened {formatRelative(inv.created_at)}{inv.created_by && <> by {inv.created_by.name}</>} · assignee <b className="font-medium text-foreground">{inv.assignee?.name ?? "unassigned"}</b>
            </p>
          </div>
          {inv.risk && <RiskGauge score={inv.risk.score} band={inv.risk.band} />}
        </div>
      </section>

      {/* Assessment + recommendations */}
      <div className="grid gap-4 lg:grid-cols-[minmax(0,360px)_minmax(0,1fr)]">
        <section className="rounded-lg border bg-card p-4" data-testid="assessment">
          <Label>Assessment</Label>
          <p className={cn("mt-1 text-2xl font-semibold", concluded ? VERDICT_TONE[inv.verdict as Verdict] : aiVerdict ? VERDICT_TONE[aiVerdict] : aiAssess?.tone ?? "text-sev-medium")}>
            {concluded ? VERDICT_LABEL[inv.verdict as Verdict] : aiVerdict ? VERDICT_LABEL[aiVerdict] : aiAssess?.label ?? "Needs review"}
          </p>
          <p className="flex flex-wrap items-center gap-1.5 text-[11px] text-subtle">
            {byAI && <span className="rounded border border-violet-500/40 bg-violet-500/10 px-1.5 py-px text-[10px] font-semibold text-violet-500">by AI</span>}
            {concluded && !byAI ? `Analyst verdict · ${inv.concluded_at ? formatRelative(inv.concluded_at) : ""}`
              : byAI ? `Concluded by the AI${confidence ? ` · ${confidence} confidence` : ""} · awaiting analyst confirmation`
              : aiVerdict ? `AI suggests this${confidence ? ` (${confidence} confidence)` : ""} · the analyst decides`
              : aiAssess ? `AI assessment${confidence ? ` · ${confidence} confidence` : ""} · awaiting analyst decision` : "No AI analysis and no analyst verdict yet"}
          </p>
          <dl className="mt-4 grid grid-cols-2 gap-3">
            <div><Label>Severity</Label><dd className="mt-0.5 text-sm font-semibold capitalize">{inv.severity}</dd></div>
            <div><Label>Status</Label><dd className="mt-0.5 text-sm font-semibold">{STATUS_LABEL[inv.status]}</dd></div>
          </dl>
          <Label className="mt-4">Analyst decision</Label>
          {byAI && edit ? (
            <div className="mt-1.5 grid gap-2" data-testid="confirm-ai">
              <Button size="sm" onClick={() => setConcluding(inv.verdict as Verdict)}><CheckCircle2 className="size-3.5" /> Confirm AI verdict</Button>
              <div className="grid grid-cols-3 gap-1.5">
                {DECISIONS.filter((x) => x.v !== inv.verdict).map(({ v, icon: Icon, cls }) => (
                  <button key={v} type="button" onClick={() => setConcluding(v)} className={cn("flex items-center justify-center gap-1 rounded-md border px-1.5 py-1.5 text-[11px] font-medium transition-colors", cls)}><Icon className="size-3" /> {VERDICT_LABEL[v]}</button>
                ))}
              </div>
            </div>
          ) : concluded ? (
            <p className="mt-1.5 flex items-center gap-2 rounded-md border px-3 py-2 text-sm"><CheckCircle2 className="size-4 text-primary" /> {VERDICT_LABEL[inv.verdict as Verdict]}{inv.concluded_at && <span className="ml-auto text-[11px] text-subtle">{formatDateTime(inv.concluded_at)}</span>}</p>
          ) : decide ? (
            <div className="mt-1.5 grid grid-cols-2 gap-2" data-testid="decision">
              {DECISIONS.map(({ v, icon: Icon, cls }) => (
                <button key={v} type="button" onClick={() => setConcluding(v)} className={cn("flex items-center justify-center gap-1.5 rounded-md border px-2 py-2 text-xs font-medium transition-colors", cls, aiVerdict === v && "ring-2 ring-primary/40")} title={aiVerdict === v ? "The AI suggests this verdict" : undefined}><Icon className="size-3.5" /> {VERDICT_LABEL[v]}{aiVerdict === v && <span className="text-[9px] font-semibold text-primary">AI</span>}</button>
              ))}
            </div>
          ) : <p className="mt-1.5 text-xs text-muted-foreground">Requires investigation.execute on an open investigation.</p>}
        </section>

        <section className="rounded-lg border bg-card p-4" data-testid="recommendations">
          <div className="flex items-center justify-between gap-2"><Label icon={<Lightbulb className="size-3.5" />}>Recommendations</Label>
            {d?.ai && <span className="text-[10px] text-subtle">from the AI analysis · advisory, nothing is executed</span>}</div>
          <Recommendations d={d} inv={inv} />
        </section>
      </div>

      {/* Actions */}
      <div className="flex flex-wrap items-center gap-2 rounded-lg border bg-card px-3 py-2" data-testid="action-bar">
        {ai && <Button size="sm" variant={d ? "outline" : "default"} onClick={() => runAI.mutate()} disabled={analysisBusy || runAI.isPending || inv.alerts.length === 0}>
          {analysisBusy ? <Loader2 className="size-3.5 animate-spin" /> : <Sparkles className="size-3.5" />} {analysisBusy ? (analysisJob?.status === "queued" ? "Queued…" : "Analysing…") : d ? "Re-run AI analysis" : "Run AI analysis"}
        </Button>}
        {can("attack_graph.read") && inv.alerts.length > 0 && <Button size="sm" variant="ghost" asChild><Link href={`/attack-graph?investigation=${inv.id}&hours=24`}><GitBranch className="size-3.5" /> Attack graph</Link></Button>}
        {can("timeline.read") && inv.alerts.length > 0 && <Button size="sm" variant="ghost" asChild><Link href={`/timeline?investigation=${inv.id}&hours=24`}><History className="size-3.5" /> Timeline</Link></Button>}
        {(can("response.request") || can("response.approve") || can("response.execute")) && <Button size="sm" variant="ghost" asChild><Link href="/automation/actions"><Zap className="size-3.5" /> Response &amp; forensics</Link></Button>}
        <span className="flex-1" />
        {can("investigation.execute") && <>
          {inv.assignee?.id !== user?.id && inv.status !== "closed" && <Button size="sm" variant="outline" onClick={() => patch.mutate({ assignee_id: user?.id })}><UserCheck className="size-3.5" /> Assign to me</Button>}
          {inv.status === "open" && <Button size="sm" variant="outline" onClick={() => patch.mutate({ status: "in_progress" })}><Play className="size-3.5" /> Start</Button>}
          {inv.status === "concluded" && <Button size="sm" variant="outline" onClick={() => patch.mutate({ status: "closed" })}>Close</Button>}
          {(inv.status === "concluded" || inv.status === "closed") && <Button size="sm" variant="outline" onClick={() => patch.mutate({ status: "in_progress", reason: "reopened" })}>Reopen</Button>}
        </>}
        {can("incidents.create") && <Button size="sm" variant={inv.verdict === "true_positive" ? "default" : "outline"} onClick={() => setRaising(true)}><Siren className="size-3.5" /> Raise incident</Button>}
      </div>
      {(incidents.data?.items.length ?? 0) > 0 && (
        <div className="-mt-2 flex flex-wrap items-center gap-2 text-xs" data-testid="linked-incidents">
          <span className="text-subtle">Incidents:</span>
          {incidents.data?.items.map((i) => <Link key={i.id} href={`/incidents/${i.id}`} className="inline-flex items-center gap-1 rounded-md border px-2 py-0.5 hover:bg-muted"><span className="font-mono">{i.ref}</span> <IncidentStatusBadge status={i.status} /></Link>)}
        </div>
      )}

      <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_minmax(0,400px)]">
        <div className="flex min-w-0 flex-col gap-4">
          <section className="rounded-lg border bg-card p-4" data-testid="summary">
            <Label icon={<FileText className="size-3.5" />}>Summary</Label>
            {inv.description && <p className="mt-2 text-sm text-muted-foreground">{inv.description}</p>}
            {d?.summary ? <div className="mt-2"><Clamp text={d.summary} /></div> : !inv.description && <p className="mt-2 text-sm text-muted-foreground">{inv.alerts.length === 0 ? "Link alerts, then run the AI analysis for a written summary." : "Run the AI analysis for a written summary of what happened."}</p>}
            {d?.evidence_counts && <p className="mt-2 text-[11px] text-subtle">Based on {d.evidence_counts.primary} linked and {d.evidence_counts.related} related alert(s) (shared entities, ±24 h).</p>}
          </section>

          <Panel title="AI analysis" description="Every statement cites evidence (A1, A2 …) that links to the alert. Advisory only; the decision is the analyst's."
            actions={latest && <span className="text-[11px] text-subtle">{formatRelative(latest.created_at)}{analyses.length > 1 && ` · ${analyses.length - 1} earlier run(s) in the activity log`}</span>}>
            {analysisJob?.status === "failed" && <p className="mb-3 rounded-md border border-sev-critical/30 bg-sev-critical/10 px-3 py-2 text-xs text-sev-critical">Last analysis failed: {analysisJob.error}</p>}
            {d ? <AIReport d={d} showSummary={false} showNextSteps={false} /> : <p className="text-sm text-muted-foreground">{inv.alerts.length === 0 ? "Link alerts first; the analysis only uses ingested evidence." : "No AI analysis yet. It builds a timeline, findings with evidence, hypotheses and ATT&CK mapping from the linked alerts."}</p>}
          </Panel>

          <Panel title={`Linked alerts (${inv.alerts.length})`} bodyClassName="p-0">
            {inv.alerts.length === 0 ? <p className="px-4 py-3 text-sm text-muted-foreground">No alerts linked. Use Alerts → select → Add to investigation.</p> : (
              <table className="w-full text-xs" data-testid="linked-alerts">
                <thead className="border-b text-left text-subtle"><tr><th className="px-4 py-2 font-normal">Alert</th><th className="font-normal">Asset</th><th className="text-center font-normal">Pre-score</th><th className="font-normal">Status</th><th className="font-normal">Time</th><th /></tr></thead>
                <tbody>{inv.alerts.map((a) => (
                  <tr key={a.id} className="border-t">
                    <td className="px-4 py-2"><span className="flex items-center gap-2"><SeverityBadge severity={a.severity} /><Link href={`/alerts/${a.id}`} className="line-clamp-1 font-medium hover:underline">{a.title}</Link></span></td>
                    <td className="font-mono text-subtle">{a.asset ?? "—"}</td>
                    <td className="text-center">{a.prescore != null ? <span title={(a.prescore_reasons ?? []).join("\n")} className={cn("rounded px-1.5 py-0.5 font-medium tabular", a.prescore >= 75 ? "bg-sev-critical/15 text-sev-critical" : a.prescore >= 50 ? "bg-sev-high/15 text-sev-high" : "bg-muted text-muted-foreground")}>{a.prescore}</span> : <span className="text-subtle">—</span>}</td>
                    <td><AlertStatusBadge status={a.status} /></td>
                    <td className="text-subtle" title={formatDateTime(a.event_time)}>{formatRelative(a.event_time)}</td>
                    <td className="pr-2 text-right">{edit && <Button variant="ghost" size="icon-xs" aria-label={`Remove ${a.title}`} onClick={() => removeAlert.mutate(a.id)}><Trash2 className="size-3" /></Button>}</td>
                  </tr>
                ))}</tbody>
              </table>
            )}
          </Panel>

          <Panel title="Activity">
            {edit && <NoteComposer id={id} onDone={refresh} />}
            <ol className="mt-3 space-y-2.5" data-testid="activity">
              {[...activity].reverse().map((e) => (
                <li key={e.id} className="text-xs">
                  <p className="text-subtle">
                    <span className="font-medium text-foreground">{e.author?.name ?? (e.kind === "ai_analysis" ? "VEXORA AI" : "System")}</span>{" "}
                    {e.kind === "note" ? "added a note" : ENTRY_TEXT[e.kind] ?? e.kind}
                    {e.kind === "status_change" && <> to {STATUS_LABEL[e.data.after as keyof typeof STATUS_LABEL] ?? String(e.data.after)}</>}
                    {e.kind === "conclusion" && <> as {VERDICT_LABEL[e.data.verdict as Verdict]}{Number(e.data.alerts_updated) > 0 && <> ({String(e.data.alerts_updated)} alerts updated)</>}</>}
                    {e.kind === "alert_added" && <> ({(e.data.alerts as string[]).length})</>}
                    {" · "}<span title={formatDateTime(e.created_at)}>{formatRelative(e.created_at)}</span>
                  </p>
                  {e.body && e.kind !== "ai_analysis" && <p className="mt-0.5 whitespace-pre-wrap">{e.body}</p>}
                </li>
              ))}
            </ol>
          </Panel>
        </div>

        <div className="flex flex-col gap-4">
          <section className="rounded-lg border bg-card p-4" data-testid="conclusion">
            <Label icon={<Scale className="size-3.5" />}>{byAI ? "AI conclusion" : "Analyst conclusion"}</Label>
            {inv.verdict && inv.conclusion ? (
              <>
                <p className={cn("mt-2 flex items-center gap-1.5 text-sm font-semibold", VERDICT_TONE[inv.verdict as Verdict])}><CheckCircle2 className="size-4" /> {VERDICT_LABEL[inv.verdict as Verdict]}
                  {byAI && <span className="ml-1 rounded border border-violet-500/40 bg-violet-500/10 px-1.5 py-px text-[10px] font-semibold text-violet-500">by AI · awaiting confirmation</span>}</p>
                <p className="mt-1.5 text-sm whitespace-pre-wrap">{inv.conclusion.replace(/^\[AI\] /, "")}</p>
                {inv.concluded_at && <p className="mt-1.5 text-[11px] text-subtle">{formatDateTime(inv.concluded_at)}</p>}
              </>
            ) : (
              <>
                <p className="mt-2 flex items-center gap-1.5 text-sm font-semibold text-sev-medium"><AlertTriangle className="size-4" /> Pending review</p>
                <p className="mt-1 text-xs text-muted-foreground">{aiVerdict ? <>The AI suggests <b>{VERDICT_LABEL[aiVerdict].toLowerCase()}</b>{confidence && <> with {confidence} confidence</>}, which is not enough to conclude on its own. An analyst records the verdict.</> : aiAssess ? <>The AI assessed this as <b>{aiAssess.label.toLowerCase()}</b>{confidence && <> with {confidence} confidence</>}. An analyst records the verdict.</> : "No verdict yet. Review the evidence, then record a decision."}</p>
              </>
            )}
          </section>
          {inv.risk && <RiskFactors risk={inv.risk} />}
          <Panel title="Entities" description="From linked alerts (structured source fields)">
            {inv.entities.length === 0 ? <p className="text-xs text-muted-foreground">None</p> : (
              <div className="flex flex-wrap gap-1">
                {inv.entities.map((e) => <Badge key={`${e.type}:${e.value}`} variant="outline" className="font-mono"><span className="text-subtle">{e.type}</span>{e.value}{e.alerts > 1 && <span className="text-subtle">×{e.alerts}</span>}</Badge>)}
              </div>
            )}
          </Panel>
          <CopilotPanel inv={inv} canAsk={ai} onAsked={refresh} />
        </div>
      </div>
      {raising && <CreateIncidentDialog investigationIds={[inv.id]} defaultTitle={inv.title} defaultSummary={inv.conclusion ?? d?.summary ?? inv.description ?? ""} onClose={() => setRaising(false)} />}
      {concluding !== false && <ConcludeDialog id={id} alerts={inv.alerts.length} initial={concluding}
        initialText={byAI && concluding === inv.verdict ? (inv.conclusion ?? "").replace(/^\[AI\] /, "") : concluding && concluding === aiVerdict ? d?.verdict_rationale ?? "" : ""}
        onClose={() => setConcluding(false)} onDone={refresh} />}
    </div>
  )
}

function Label({ children, icon, className }: { children: ReactNode; icon?: ReactNode; className?: string }) {
  return <p className={cn("flex items-center gap-1.5 text-[10px] font-semibold tracking-wider text-subtle uppercase", className)}>{icon}{children}</p>
}

function RiskGauge({ score, band }: { score: number; band: string }) {
  const r = 26, c = 2 * Math.PI * r
  return (
    <div className="flex flex-col items-center" data-testid="risk-score" title={`Risk ${score}/100 (${band})`}>
      <svg width="68" height="68" viewBox="0 0 68 68" className={BAND_TONE[band]} role="img" aria-label={`Risk score ${score} of 100, ${band}`}>
        <circle cx="34" cy="34" r={r} fill="none" stroke="currentColor" strokeOpacity="0.15" strokeWidth="6" />
        <circle cx="34" cy="34" r={r} fill="none" stroke="currentColor" strokeWidth="6" strokeLinecap="round"
          strokeDasharray={`${(score / 100) * c} ${c}`} transform="rotate(-90 34 34)" />
        <text x="34" y="39" textAnchor="middle" className="fill-foreground text-[17px] font-semibold tabular-nums">{score}</text>
      </svg>
      <span className={cn("mt-0.5 text-[10px] font-semibold tracking-wider uppercase", BAND_TONE[band])}>{band} risk</span>
    </div>
  )
}

function RiskFactors({ risk }: { risk: NonNullable<InvestigationDetail["risk"]> }) {
  return (
    <section className="rounded-lg border bg-card p-4" data-testid="risk-factors">
      <div className="flex items-baseline justify-between"><Label icon={<Crosshair className="size-3.5" />}>Risk score</Label>
        <span className={cn("text-sm font-semibold tabular", BAND_TONE[risk.band])}>{risk.score}/100</span></div>
      <div className="mt-2 h-1.5 overflow-hidden rounded-full bg-muted"><div className={cn("h-full rounded-full", SEV_BAR[risk.band === "low" ? "low" : risk.band])} style={{ width: `${risk.score}%` }} /></div>
      <ul className="mt-3 space-y-1.5 text-xs">
        {risk.factors.map((f, i) => (
          <li key={i} className="flex items-start gap-2"><span className="flex-1 text-muted-foreground">{f.label}</span>
            <span className={cn("shrink-0 font-mono tabular", i === 0 ? "text-foreground" : f.points >= 0 ? "text-sev-high" : "text-emerald-500")}>{i === 0 ? f.points : f.points >= 0 ? `+${f.points}` : f.points}</span></li>
        ))}
      </ul>
      <p className="mt-3 text-[10px] text-subtle">Explainable score, not a verdict: strongest alert, spread, AI assessment, and the analyst verdict (which overrides).</p>
    </section>
  )
}

function Recommendations({ d, inv }: { d: AnalysisData | null; inv: InvestigationDetail }) {
  const steps = d?.recommended_next_steps ?? []
  const missing = d?.missing_evidence ?? []
  const fallback = [
    inv.alerts.length === 0 ? "Link the alerts that belong to this case." : "Run the AI analysis for an evidence-based timeline, findings and hypotheses.",
    "Review the linked alerts and their entities for related activity on the same hosts and users.",
    "Record a verdict when the evidence is sufficient; raise an incident for a confirmed true positive.",
  ]
  if (!steps.length && !missing.length) {
    return <ol className="mt-3 space-y-2">{fallback.map((s, i) => <Step key={i} n={i + 1} icon={<ListChecks className="size-3.5" />} text={s} muted />)}</ol>
  }
  return (
    <div className="mt-3 grid gap-3">
      {steps.length > 0 && <ol className="space-y-2">{steps.map((s, i) => <Step key={i} n={i + 1} icon={<ClipboardList className="size-3.5" />} text={s} />)}</ol>}
      {missing.length > 0 && (
        <div><p className="mb-1 text-[11px] font-medium text-muted-foreground">Evidence still missing</p>
          <ul className="space-y-1">{missing.map((m, i) => <li key={i} className="flex gap-2 text-xs text-muted-foreground"><CircleHelp className="mt-0.5 size-3.5 shrink-0 text-sev-medium" />{m}</li>)}</ul></div>
      )}
    </div>
  )
}

function Step({ n, icon, text, muted }: { n: number; icon: ReactNode; text: string; muted?: boolean }) {
  return (
    <li className="flex gap-2.5 text-sm">
      <span className="flex size-6 shrink-0 items-center justify-center rounded-md border bg-background text-muted-foreground" aria-hidden>{icon}</span>
      <span className={cn("pt-0.5", muted && "text-muted-foreground")}><span className="mr-1 text-xs text-subtle">{n}.</span>{text}</span>
    </li>
  )
}

function NoteComposer({ id, onDone }: { id: string; onDone: () => void }) {
  const [body, setBody] = useState("")
  const add = useMutation({
    mutationFn: () => api(`/investigations/${id}/notes`, { method: "POST", body: { body } }),
    onSuccess: () => { setBody(""); onDone() },
    onError: (e) => toastError(e),
  })
  return (
    <form onSubmit={(e) => { e.preventDefault(); if (body.trim()) add.mutate() }} className="flex flex-col gap-2">
      <Textarea aria-label="Add a note" rows={2} placeholder="Add a note (findings, actions taken, hand-over)…" value={body} onChange={(e) => setBody(e.target.value)} className="text-xs" />
      <Button size="sm" type="submit" className="self-end" disabled={!body.trim() || add.isPending}>{add.isPending && <Loader2 className="size-3.5 animate-spin" />} Add note</Button>
    </form>
  )
}

function CopilotPanel({ inv, canAsk, onAsked }: { inv: InvestigationDetail; canAsk: boolean; onAsked: () => void }) {
  const [question, setQuestion] = useState("")
  const [errors, setErrors] = useState<string[] | null>(null)
  const ask = useMutation({
    mutationFn: (text: string) => api(`/investigations/${inv.id}/copilot`, { method: "POST", body: { question: text } }),
    onSuccess: () => { setQuestion(""); setErrors(null); onAsked() },
    onError: (e) => setErrors(errorLines(e)),
  })
  const convo = inv.entries.filter((e) => e.kind === "copilot_question" || e.kind === "copilot_answer")
  const jobs = new Map(inv.ai_jobs.map((j) => [j.id, j]))
  const answered = new Set(convo.filter((e) => e.kind === "copilot_answer").map((e) => String(e.data.analysis_id)))
  function submit(e: FormEvent) { e.preventDefault(); if (question.trim().length >= 3) ask.mutate(question.trim()) }
  const lastAnswer = [...convo].reverse().find((e) => e.kind === "copilot_answer")
  const followUps = (lastAnswer?.data as CopilotData | undefined)?.follow_up_questions ?? []
  return (
    <Panel title="Investigation Copilot" description="Answers only from this investigation's evidence, notes and earlier answers. It cannot search, change data or take actions.">
      <ol className="max-h-[520px] space-y-3 overflow-y-auto" data-testid="copilot">
        {convo.length === 0 && <li className="text-xs text-muted-foreground">Ask about the linked alerts, e.g. “Which host was targeted first?” or “What would confirm a compromise?”.</li>}
        {convo.map((e) => {
          if (e.kind === "copilot_question") {
            const job = jobs.get(String(e.data.analysis_id))
            const pending = !answered.has(String(e.data.analysis_id))
            return (
              <li key={e.id} className="text-xs">
                <p className="ml-6 rounded-md bg-primary/10 px-2.5 py-1.5"><span className="block text-[10px] text-subtle">{e.author?.name ?? "Analyst"}</span>{e.body}</p>
                {pending && job?.status === "failed" && <p className="mt-1 text-[11px] text-sev-critical">Not answered: {job.error}</p>}
                {pending && job && (job.status === "queued" || job.status === "running") && <p className="mt-1 flex items-center gap-1 text-[11px] text-subtle"><Loader2 className="size-3 animate-spin" /> {job.status === "queued" ? "Queued…" : "Thinking…"}</p>}
              </li>
            )
          }
          const d = e.data as CopilotData
          return (
            <li key={e.id} className="mr-6 rounded-md border px-2.5 py-1.5 text-xs">
              <p className="mb-0.5 flex items-center gap-1 text-[10px] text-subtle"><Bot className="size-3" /> Copilot{d.confidence && <> · confidence {d.confidence}</>}{d.ai?.pseudonymized && <> · {d.ai.entities_masked} values masked</>}</p>
              <p className="whitespace-pre-wrap">{e.body}</p>
              {d.evidence_ids && d.evidence_ids.length > 0 && <p className="mt-1 text-[11px] text-subtle">Evidence<EvidenceRefs ids={d.evidence_ids} refs={d.evidence_refs} /></p>}
              {d.limitations && d.limitations.length > 0 && <p className="mt-1 text-[11px] text-subtle">Limits: {d.limitations.join("; ")}</p>}
              {d.validation && d.validation.length > 0 && <p className="mt-1 text-[11px] text-sev-medium">Output checks: {d.validation.join("; ")}</p>}
            </li>
          )
        })}
      </ol>
      {canAsk ? (
        <form onSubmit={submit} className="mt-3 flex flex-col gap-2">
          {followUps.length > 0 && (
            <div className="flex flex-wrap gap-1">
              {followUps.slice(0, 3).map((f) => <button key={f} type="button" onClick={() => setQuestion(f)} className="rounded-sm border px-1.5 py-0.5 text-left text-[11px] text-muted-foreground hover:bg-muted">{f}</button>)}
            </div>
          )}
          <div className="flex gap-2">
            <Textarea aria-label="Ask the copilot" rows={2} maxLength={2000} placeholder="Ask about this investigation…" value={question} onChange={(e) => setQuestion(e.target.value)}
              onKeyDown={(e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); submit(e) } }} className="text-xs" />
            <Button type="submit" size="icon" aria-label="Send question" disabled={question.trim().length < 3 || ask.isPending}>{ask.isPending ? <Loader2 className="size-4 animate-spin" /> : <Send className="size-4" />}</Button>
          </div>
          <FormError lines={errors} />
        </form>
      ) : <p className={cn("mt-3 flex items-center gap-1 text-[11px] text-subtle")}><MessageSquare className="size-3" /> Asking requires investigation.execute and ai.execute{inv.status === "closed" ? " on an open investigation" : ""}.</p>}
    </Panel>
  )
}

function ConcludeDialog({ id, alerts, initial, initialText, onClose, onDone }: { id: string; alerts: number; initial?: Verdict | null; initialText?: string; onClose: () => void; onDone: () => void }) {
  const { can } = useAuth()
  const [verdict, setVerdict] = useState<Verdict | null>(initial ?? null)
  const [conclusion, setConclusion] = useState(initialText ?? "")
  const [apply, setApply] = useState(false)
  const [errors, setErrors] = useState<string[] | null>(null)
  const save = useMutation({
    mutationFn: () => api(`/investigations/${id}/conclude`, { method: "POST", body: { verdict, conclusion, apply_to_alerts: apply } }),
    onSuccess: () => { onDone(); toast.success("Investigation concluded"); onClose() },
    onError: (e) => setErrors(errorLines(e)),
  })
  const target = verdict === "false_positive" ? "False Positive" : "Resolved"
  return (
    <Dialog open onOpenChange={(o) => !o && !save.isPending && onClose()}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>Conclude investigation</DialogTitle>
          <DialogDescription>Record your verdict. AI output is advisory; this decision is yours and is audited.</DialogDescription>
        </DialogHeader>
        <div className="flex flex-col gap-3">
          <div className="grid grid-cols-2 gap-2" role="radiogroup" aria-label="Verdict">
            {(Object.keys(VERDICT_LABEL) as Verdict[]).map((v) => (
              <button key={v} type="button" role="radio" aria-checked={verdict === v} onClick={() => setVerdict(v)}
                className={cn("rounded-md border px-3 py-2 text-left text-sm", verdict === v ? "border-primary bg-primary/10" : "hover:bg-muted")}>{VERDICT_LABEL[v]}</button>
            ))}
          </div>
          <Textarea aria-label="Conclusion" rows={4} placeholder="What happened, the evidence for it, and what was done (min 10 characters)" value={conclusion} onChange={(e) => setConclusion(e.target.value)} />
          <label className={cn("flex items-start gap-2 text-xs", !can("alerts.close") && "opacity-60")}>
            <input type="checkbox" className="mt-0.5" checked={apply} disabled={!can("alerts.close") || alerts === 0} onChange={(e) => setApply(e.target.checked)} />
            <span>Also set the {alerts} linked alert(s) to <b>{verdict ? target : "Resolved / False Positive"}</b>.
              {!can("alerts.close") && " Requires the alerts.close permission."}</span>
          </label>
          <FormError lines={errors} />
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={onClose} disabled={save.isPending}>Cancel</Button>
          <Button onClick={() => save.mutate()} disabled={!verdict || conclusion.trim().length < 10 || save.isPending}>{save.isPending && <Loader2 className="size-4 animate-spin" />} Conclude</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
