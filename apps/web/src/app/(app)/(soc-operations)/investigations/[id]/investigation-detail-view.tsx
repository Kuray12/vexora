"use client"

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import Link from "next/link"
import { useParams } from "next/navigation"
import {
  AlertTriangle, ArrowLeft, Bot, CheckCircle2, CircleHelp, Crosshair, GitBranch, History,
  Link2, Loader2, MessageSquare, Microscope, Play, Scale, Send, ShieldAlert, ShieldCheck, ShieldX,
  Siren, Sparkles, Trash2, UserCheck, Zap,
} from "lucide-react"
import { useState, type FormEvent, type ReactNode } from "react"
import { toast } from "sonner"

import { AlertStatusBadge, SeverityBadge } from "@/components/soc-operations/alerts/severity-badge"
import { FormError } from "@/components/auth/form-bits"
import { CreateIncidentDialog, IncidentStatusBadge } from "@/components/soc-operations/incidents/incident-ui"
import { InvestigationStatusBadge, VerdictBadge } from "@/components/soc-operations/investigations/badges"
import { SlaTargets } from "@/components/soc-operations/sla/sla-ui"
import { AI_ASSESSMENT, AIReport, Clamp, type AIReportData } from "@/components/ai-intelligence/ai-report"
import { EvidenceRefs, type AIStepOutput } from "@/components/ai-intelligence/orchestration/ai-output"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import {
  Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle,
} from "@/components/ui/dialog"
import { Panel } from "@/components/ui/panel"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { ErrorState, LoadingState } from "@/components/ui/states"
import { Textarea } from "@/components/ui/textarea"
import { api, errorLines } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import { formatDateTime, formatRelative } from "@/lib/format"
import { toastError } from "@/lib/hooks"
import type { Incident } from "@/lib/incidents"
import { STATUS_LABEL, VERDICT_LABEL, type AssetRef, type InvestigationDetail, type InvestigationEntry, type Verdict } from "@/lib/investigations"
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
  const copilotCount = inv.entries.filter((e) => e.kind === "copilot_question").length
  const aiAssess = d?.assessment ? AI_ASSESSMENT[d.assessment] : undefined
  const confidence = d?.report?.confidence
  const concluded = !!inv.verdict
  const byAI = concluded && inv.verdict_source === "ai"
  const aiVerdict = (d?.verdict && d.verdict !== "inconclusive" ? d.verdict : null) as Verdict | null
  const decide = edit && (inv.status === "open" || inv.status === "in_progress")
  const assets = new Set(inv.alerts.map((a) => a.asset).filter(Boolean)).size
  const verdictTone = concluded ? VERDICT_TONE[inv.verdict as Verdict] : aiVerdict ? VERDICT_TONE[aiVerdict] : aiAssess?.tone ?? "text-sev-medium"
  const verdictText = concluded ? VERDICT_LABEL[inv.verdict as Verdict] : aiVerdict ? VERDICT_LABEL[aiVerdict] : aiAssess?.label ?? "Needs review"
  const bySev = SEV_ORDER.map((s) => ({ key: s, n: inv.alerts.filter((a) => a.severity === s).length }))
  const types = [...new Set(inv.entities.map((e) => e.type))]
  const assetById = new Map((inv.assets ?? []).map((a) => [a.id, a]))
  const assetOf = (name: string) => {
    const id = inv.asset_names?.[name]
    return id ? assetById.get(id) : undefined
  }
  const topPre = inv.alerts.reduce<number | null>((m, a) => (a.prescore != null && (m == null || a.prescore > m) ? a.prescore : m), null)

  return (
    <div className="flex flex-col gap-5">
      <Button variant="ghost" size="sm" asChild className="-mb-2 -ml-2 self-start text-muted-foreground"><Link href="/investigations"><ArrowLeft className="size-3.5" /> Case Management</Link></Button>

      {/* ---------------------------------------------------------------- header */}
      <section className="relative overflow-hidden rounded-lg border bg-card" data-testid="investigation-header">
        <div className="relative flex flex-col gap-5 p-6 lg:flex-row lg:items-start">
          {inv.risk ? <RiskGauge score={inv.risk.score} band={inv.risk.band} /> : (
            <div className="flex size-[84px] shrink-0 flex-col items-center justify-center rounded-lg border border-dashed text-subtle"><Microscope className="size-6" /><span className="mt-1 text-xs font-medium">No score</span></div>
          )}
          <div className="min-w-0 flex-1">
            <p className="flex items-center gap-2 text-xs text-muted-foreground">
              <span className="font-mono font-medium text-foreground/80">{inv.ref}</span>
              <span aria-hidden className="text-subtle">/</span><span>Case</span>
            </p>
            <h1 className="mt-1 max-w-4xl text-2xl leading-tight font-semibold tracking-tight text-balance">{inv.title}</h1>
            <div className="mt-3 flex flex-wrap items-center gap-1.5">
              <InvestigationStatusBadge status={inv.status} /><SeverityBadge severity={inv.severity} /><VerdictBadge verdict={inv.verdict} />
              {byAI && <Badge variant="ai">by AI</Badge>}
              <span className="ml-1 text-xs text-muted-foreground">
                Opened {formatRelative(inv.created_at)}{inv.created_by && <> by {inv.created_by.name}</>} · {inv.assignee ? <>owned by <span className="text-foreground">{inv.assignee.name}</span></> : "no owner"}
              </span>
            </div>
          </div>
          {can("investigation.execute") || can("incidents.create") ? (
            <div className="flex shrink-0 flex-wrap gap-2">
              {can("investigation.execute") && <>
                {inv.assignee?.id !== user?.id && inv.status !== "closed" && <Button variant="outline" onClick={() => patch.mutate({ assignee_id: user?.id })}><UserCheck className="size-4" /> Assign to me</Button>}
                {inv.status === "open" && <Button variant="outline" onClick={() => patch.mutate({ status: "in_progress" })}><Play className="size-4" /> Start</Button>}
                {inv.status === "concluded" && <Button variant="outline" onClick={() => patch.mutate({ status: "closed" })}>Close</Button>}
                {(inv.status === "concluded" || inv.status === "closed") && <Button variant="outline" onClick={() => patch.mutate({ status: "in_progress", reason: "reopened" })}>Reopen</Button>}
              </>}
              {can("incidents.create") && <Button variant={inv.verdict === "true_positive" ? "default" : "outline"} onClick={() => setRaising(true)}><Siren className="size-4" /> Raise incident</Button>}
            </div>
          ) : null}
        </div>

        <div className="relative grid grid-cols-2 divide-x divide-y border-t md:grid-cols-4 md:divide-y-0" data-testid="case-signals">
          <Signal label="Alerts" value={inv.alerts.length} sub={bySev.filter((s) => s.n).map((s) => `${s.n} ${s.key}`).join(" · ") || "none linked"}>
            <Bar parts={bySev.map((s) => ({ ...s, className: SEV_BAR[s.key] }))} />
          </Signal>
          <Signal label="Entities" value={inv.entities.length} sub={types.map((t) => `${inv.entities.filter((e) => e.type === t).length} ${t}`).join(" · ") || "none"} />
          <Signal label="Highest pre-score" value={topPre ?? "—"} sub={`${assets} asset${assets === 1 ? "" : "s"} affected`}>
            <div className="h-1.5 overflow-hidden rounded-full bg-muted"><div className={cn("h-full rounded-full", (topPre ?? 0) >= 75 ? "bg-sev-critical" : (topPre ?? 0) >= 50 ? "bg-sev-high" : "bg-sev-medium")} style={{ width: `${topPre ?? 0}%` }} /></div>
          </Signal>
          <Signal label="AI analysis" value={<span className={cn("text-lg", d ? verdictTone : "text-subtle")}>{d ? (aiVerdict ? VERDICT_LABEL[aiVerdict] : aiAssess?.label ?? "Done") : "Not run"}</span>}
            sub={latest ? `${confidence ? `${confidence} confidence · ` : ""}${analyses.length} run${analyses.length === 1 ? "" : "s"} · ${formatRelative(latest.created_at)}` : "advisory only"}>
            <div className="h-1.5 overflow-hidden rounded-full bg-muted"><div className="h-full rounded-full bg-ai" style={{ width: confidence === "high" ? "100%" : confidence === "medium" ? "66%" : confidence === "low" ? "33%" : "0%" }} /></div>
          </Signal>
        </div>

        <div className="relative flex flex-wrap items-center gap-1 border-t bg-muted/20 px-4 py-2" data-testid="action-bar">
          {ai && <Button size="sm" variant={d ? "ghost" : "default"} onClick={() => runAI.mutate()} disabled={analysisBusy || runAI.isPending || inv.alerts.length === 0}>
            {analysisBusy ? <Loader2 className="size-3.5 animate-spin" /> : <Sparkles className="size-3.5" />} {analysisBusy ? (analysisJob?.status === "queued" ? "Queued…" : "Analysing…") : d ? "Re-run AI analysis" : "Run AI analysis"}
          </Button>}
          {can("attack_graph.read") && inv.alerts.length > 0 && <Button size="sm" variant="ghost" asChild><Link href={`/attack-graph?investigation=${inv.id}&hours=24`}><GitBranch className="size-3.5" /> Attack graph</Link></Button>}
          {can("timeline.read") && inv.alerts.length > 0 && <Button size="sm" variant="ghost" asChild><Link href={`/timeline?investigation=${inv.id}&hours=24`}><History className="size-3.5" /> Timeline</Link></Button>}
          {(can("response.request") || can("response.approve") || can("response.execute")) && <Button size="sm" variant="ghost" asChild><Link href="/automation/actions"><Zap className="size-3.5" /> Response &amp; forensics</Link></Button>}
          {(incidents.data?.items.length ?? 0) > 0 && (
            <div className="ml-auto flex flex-wrap items-center gap-2 text-xs" data-testid="linked-incidents">
              <span className="text-muted-foreground">Incidents</span>
              {incidents.data?.items.map((i) => <Link key={i.id} href={`/incidents/${i.id}`} className="inline-flex items-center gap-1.5 rounded-md border bg-card px-2 py-0.5 hover:bg-muted"><span className="font-mono">{i.ref}</span> <IncidentStatusBadge status={i.status} /></Link>)}
            </div>
          )}
        </div>
      </section>

      {/* ---------------------------------------------------------------- decision */}
      <section className="grid overflow-hidden rounded-lg border bg-card lg:grid-cols-[minmax(0,1fr)_minmax(0,460px)]" data-testid="assessment">
        <div className="flex items-start gap-4 p-5">
          <span className={cn("flex size-11 shrink-0 items-center justify-center rounded-lg border bg-background", verdictTone)}><Scale className="size-5" /></span>
          <div className="min-w-0">
            <p className="text-xs font-medium text-muted-foreground">Assessment</p>
            <p className={cn("text-2xl leading-tight font-semibold", verdictTone)}>{verdictText}</p>
            <p className="mt-1 text-xs text-muted-foreground">
              {concluded && !byAI ? `Analyst verdict · ${inv.concluded_at ? formatDateTime(inv.concluded_at) : ""}`
                : byAI ? `Concluded by the AI${confidence ? ` · ${confidence} confidence` : ""} · awaiting analyst confirmation`
                : aiVerdict ? `AI suggests this${confidence ? ` (${confidence} confidence)` : ""} · the analyst decides`
                : aiAssess ? `AI assessment${confidence ? ` · ${confidence} confidence` : ""} · awaiting analyst decision` : "No AI analysis and no analyst verdict yet"}
            </p>
          </div>
        </div>
        <div className="border-t bg-muted/20 p-5 lg:border-t-0 lg:border-l">
          <p className="mb-2 text-xs font-medium text-muted-foreground">Analyst decision</p>
          {byAI && edit ? (
            <div className="grid gap-2" data-testid="confirm-ai">
              <Button size="sm" onClick={() => setConcluding(inv.verdict as Verdict)}><CheckCircle2 className="size-3.5" /> Confirm AI verdict</Button>
              <div className="grid grid-cols-3 gap-1.5">
                {DECISIONS.filter((x) => x.v !== inv.verdict).map(({ v, icon: Icon, cls }) => (
                  <button key={v} type="button" onClick={() => setConcluding(v)} className={cn("flex items-center justify-center gap-1 rounded-md border bg-card px-1.5 py-1.5 text-[11px] font-medium transition-colors", cls)}><Icon className="size-3" /> {VERDICT_LABEL[v]}</button>
                ))}
              </div>
            </div>
          ) : concluded ? (
            <p className="flex items-center gap-2 rounded-md border bg-card px-3 py-2.5 text-sm"><CheckCircle2 className={cn("size-4", VERDICT_TONE[inv.verdict as Verdict])} /> <span className="font-medium">{VERDICT_LABEL[inv.verdict as Verdict]}</span>{inv.concluded_at && <span className="ml-auto text-[11px] text-muted-foreground">{formatRelative(inv.concluded_at)}</span>}</p>
          ) : decide ? (
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-4" data-testid="decision">
              {DECISIONS.map(({ v, icon: Icon, cls }) => (
                <button key={v} type="button" onClick={() => setConcluding(v)} className={cn("flex flex-col items-center justify-center gap-1 rounded-md border bg-card px-2 py-2 text-xs font-medium transition-colors", cls, aiVerdict === v && "ring-2 ring-primary/40")} title={aiVerdict === v ? "The AI suggests this verdict" : undefined}><Icon className="size-4" /> {VERDICT_LABEL[v]}{aiVerdict === v && <span className="text-[9px] font-semibold text-primary">AI suggests</span>}</button>
              ))}
            </div>
          ) : <p className="text-xs text-muted-foreground">Requires investigation.execute on an open investigation.</p>}
        </div>
      </section>

      {/* ---------------------------------------------------------------- body */}
      <div className="grid gap-6 xl:grid-cols-[minmax(0,1fr)_380px]">
        <Tabs defaultValue="overview" className="min-w-0 gap-5">
          <TabsList variant="line" className="h-auto min-h-10 w-full flex-wrap justify-start gap-4 border-b" data-testid="case-tabs">
            <TabsTrigger value="overview" className="flex-none px-0.5">Overview</TabsTrigger>
            <TabsTrigger value="analysis" className="flex-none px-0.5">AI analysis {analyses.length > 0 && <Count n={analyses.length} />}</TabsTrigger>
            <TabsTrigger value="alerts" className="flex-none px-0.5">Alerts <Count n={inv.alerts.length} /></TabsTrigger>
            <TabsTrigger value="copilot" className="flex-none px-0.5">Copilot {copilotCount > 0 && <Count n={copilotCount} />}</TabsTrigger>
          </TabsList>

          <TabsContent value="overview" className="flex flex-col gap-5">
            <Panel title="Summary" actions={d?.evidence_counts && <span className="text-[11px] text-muted-foreground">{d.evidence_counts.primary} linked · {d.evidence_counts.related} related alerts</span>}>
              <div data-testid="summary">
                {inv.description && <p className="text-sm text-muted-foreground">{inv.description}</p>}
                {d?.summary ? <div className={cn(inv.description && "mt-2")}><Clamp text={d.summary} /></div> : !inv.description && <p className="text-sm text-muted-foreground">{inv.alerts.length === 0 ? "Link alerts, then run the AI analysis for a written summary." : "Run the AI analysis for a written summary of what happened."}</p>}
              </div>
            </Panel>
            <Panel title="Recommendations" description={d?.ai ? "From the AI analysis · advisory, nothing is executed" : "Suggested next steps"}>
              <div data-testid="recommendations"><Recommendations d={d} inv={inv} /></div>
            </Panel>
          </TabsContent>

          <TabsContent value="analysis">
            <Panel title="AI analysis" description="Every statement cites evidence (A1, A2 …) that links to the alert. Advisory only; the decision is the analyst's."
              actions={latest && <span className="text-[11px] text-subtle">{formatRelative(latest.created_at)}{analyses.length > 1 && ` · ${analyses.length - 1} earlier run(s) in the activity log`}</span>}>
              {analysisJob?.status === "failed" && <p className="mb-3 rounded-md border border-sev-critical/30 bg-sev-critical/10 px-3 py-2 text-xs text-sev-critical">Last analysis failed: {analysisJob.error}</p>}
              {d ? <AIReport d={d} showSummary={false} showNextSteps={false} /> : <p className="text-sm text-muted-foreground">{inv.alerts.length === 0 ? "Link alerts first; the analysis only uses ingested evidence." : "No AI analysis yet. It builds a timeline, findings with evidence, hypotheses and ATT&CK mapping from the linked alerts."}</p>}
            </Panel>
          </TabsContent>

          <TabsContent value="alerts">
            <Panel title="Linked alerts" actions={<Count n={inv.alerts.length} />} bodyClassName="p-0">
              {inv.alerts_restricted ? <p className="px-4 py-4 text-sm text-muted-foreground">Alerts are hidden: viewing them requires the alerts.read permission.</p> : inv.alerts.length === 0 ? <p className="px-4 py-4 text-sm text-muted-foreground">No alerts linked. Use Alerts → select → Add to investigation.</p> : (
                <table className="w-full text-xs" data-testid="linked-alerts">
                  <thead className="border-b bg-muted/30 text-left text-xs text-muted-foreground">
                    <tr><th className="px-4 py-2 font-medium">Severity</th><th className="py-2 font-medium">Alert</th><th className="hidden py-2 font-medium md:table-cell">Asset</th><th className="py-2 text-center font-medium">Pre-score</th><th className="py-2 font-medium">Status</th><th className="py-2 text-right font-medium">Event time</th><th className="w-10" /></tr>
                  </thead>
                  <tbody className="divide-y">{inv.alerts.map((a) => (
                    <tr key={a.id} className="hover:bg-muted/30">
                      <td className="px-4 py-2.5"><SeverityBadge severity={a.severity} /></td>
                      <td className="py-2.5 pr-3"><Link href={`/alerts/${a.id}`} className="line-clamp-1 font-medium hover:underline">{a.title}</Link></td>
                      <td className="hidden py-2.5 pr-3 font-mono text-muted-foreground md:table-cell">{a.asset ?? "—"}</td>
                      <td className="py-2.5 text-center">{a.prescore != null ? <span title={(a.prescore_reasons ?? []).join("\n")} className={cn("rounded px-1.5 py-0.5 font-medium tabular", a.prescore >= 75 ? "bg-sev-critical/15 text-sev-critical" : a.prescore >= 50 ? "bg-sev-high/15 text-sev-high" : "bg-muted text-muted-foreground")}>{a.prescore}</span> : <span className="text-subtle">—</span>}</td>
                      <td className="py-2.5"><AlertStatusBadge status={a.status} /></td>
                      <td className="py-2.5 text-right whitespace-nowrap text-muted-foreground tabular" title={formatDateTime(a.event_time)}>{formatRelative(a.event_time)}</td>
                      <td className="pr-3 text-right">{edit && <Button variant="ghost" size="icon-xs" aria-label={`Remove ${a.title}`} onClick={() => removeAlert.mutate(a.id)}><Trash2 className="size-3" /></Button>}</td>
                    </tr>
                  ))}</tbody>
                </table>
              )}
            </Panel>
          </TabsContent>

          <TabsContent value="copilot">
            <CopilotPanel inv={inv} canAsk={ai} onAsked={refresh} />
          </TabsContent>
        </Tabs>

        <aside className="flex flex-col gap-5">
          <section className="rounded-lg border bg-card p-4" data-testid="conclusion">
            <Label icon={<Scale className="size-3.5" />}>{byAI ? "AI conclusion" : "Analyst conclusion"}</Label>
            {inv.verdict && inv.conclusion ? (
              <>
                <p className={cn("mt-2 flex items-center gap-1.5 text-sm font-semibold", VERDICT_TONE[inv.verdict as Verdict])}><CheckCircle2 className="size-4" /> {VERDICT_LABEL[inv.verdict as Verdict]}
                  {byAI && <span className="ml-1 rounded border border-violet-500/40 bg-violet-500/10 px-1.5 py-px text-[10px] font-semibold text-violet-500">by AI · awaiting confirmation</span>}</p>
                <div className="mt-1.5 text-sm"><Clamp text={inv.conclusion.replace(/^\[AI\] /, "")} /></div>
                {inv.concluded_at && <p className="mt-1.5 text-[11px] text-subtle">{formatDateTime(inv.concluded_at)}</p>}
              </>
            ) : (
              <>
                <p className="mt-2 flex items-center gap-1.5 text-sm font-semibold text-sev-medium"><AlertTriangle className="size-4" /> Pending review</p>
                <p className="mt-1 text-xs text-muted-foreground">{aiVerdict ? <>The AI suggests <b>{VERDICT_LABEL[aiVerdict].toLowerCase()}</b>{confidence && <> with {confidence} confidence</>}, which is not enough to conclude on its own. An analyst records the verdict.</> : aiAssess ? <>The AI assessed this as <b>{aiAssess.label.toLowerCase()}</b>{confidence && <> with {confidence} confidence</>}. An analyst records the verdict.</> : "No verdict yet. Review the evidence, then record a decision."}</p>
              </>
            )}
          </section>
          {inv.sla && (
            <Panel title="Service level" description="Time to verdict, from when it was opened">
              <SlaTargets sla={inv.sla} />
            </Panel>
          )}
          {inv.risk && <RiskFactors risk={inv.risk} />}
          <Panel title="Entities" description="From linked alerts (structured source fields)">
            {inv.entities.length === 0 ? <p className="text-xs text-muted-foreground">None</p> : (
              <div className="flex flex-col gap-3">
                {types.map((t) => (
                  <div key={t}>
                    <p className="mb-1 text-xs font-medium text-muted-foreground">{t} · {inv.entities.filter((e) => e.type === t).length}</p>
                    <div className="flex flex-wrap gap-1">{inv.entities.filter((e) => e.type === t).map((e) => <EntityChip key={`${e.type}:${e.value}`} e={e} asset={assetOf(e.value)} />)}</div>
                  </div>
                ))}
              </div>
            )}
          </Panel>
          <Panel title="Activity" description={`${activity.length} entries, newest first`}>
            {edit && <NoteComposer id={id} onDone={refresh} />}
            <ol className={cn("max-h-[520px] overflow-y-auto", edit && "mt-4")} data-testid="activity">
              {[...activity].reverse().map((e, i, all) => {
                const Icon = ENTRY_ICON[e.kind] ?? MessageSquare
                return (
                  <li key={e.id} className="relative flex gap-3 pb-4 text-xs">
                    {i < all.length - 1 && <span aria-hidden className="absolute top-7 bottom-0 left-[13px] w-px bg-border" />}
                    <span className={cn("relative flex size-7 shrink-0 items-center justify-center rounded-full border bg-background", e.kind === "ai_analysis" && "border-ai/40 text-ai")}><Icon className="size-3.5" aria-hidden /></span>
                    <div className="min-w-0 pt-1">
                      <p className="text-subtle">
                        <span className="font-medium text-foreground">{e.author?.name ?? (e.kind === "ai_analysis" ? "VEXORA AI" : "System")}</span>{" "}
                        {e.kind === "note" ? "added a note" : ENTRY_TEXT[e.kind] ?? e.kind}
                        {e.kind === "status_change" && <> to {STATUS_LABEL[e.data.after as keyof typeof STATUS_LABEL] ?? String(e.data.after)}</>}
                        {e.kind === "conclusion" && <> as <span className="font-medium text-foreground">{VERDICT_LABEL[e.data.verdict as Verdict]}</span>{Number(e.data.alerts_updated) > 0 && <> ({String(e.data.alerts_updated)} alerts updated)</>}</>}
                        {e.kind === "alert_added" && <> ({(e.data.alerts as string[]).length})</>}
                      </p>
                      <p className="text-[10.5px] text-subtle" title={formatDateTime(e.created_at)}>{formatRelative(e.created_at)}</p>
                      {e.body && e.kind !== "ai_analysis" && <div className="mt-1 rounded-md bg-muted/50 px-2 py-1.5"><Clamp text={e.body.replace(/^\[AI\] /, "")} /></div>}
                    </div>
                  </li>
                )
              })}
            </ol>
          </Panel>
        </aside>
      </div>
      {raising && <CreateIncidentDialog investigationIds={[inv.id]} defaultTitle={inv.title} defaultSummary={inv.conclusion ?? d?.summary ?? inv.description ?? ""} onClose={() => setRaising(false)} />}
      {concluding !== false && <ConcludeDialog id={id} alerts={inv.alerts.length} initial={concluding}
        initialText={byAI && concluding === inv.verdict ? (inv.conclusion ?? "").replace(/^\[AI\] /, "") : concluding && concluding === aiVerdict ? d?.verdict_rationale ?? "" : ""}
        onClose={() => setConcluding(false)} onDone={refresh} />}
    </div>
  )
}

const SEV_ORDER = ["critical", "high", "medium", "low"] as const
const ENTRY_ICON: Partial<Record<InvestigationEntry["kind"], typeof MessageSquare>> = {
  created: Microscope, alert_added: Link2, alert_removed: Trash2, status_change: Play, assignment: UserCheck,
  conclusion: Scale, ai_analysis: Sparkles, note: MessageSquare,
}

function Count({ n }: { n: number }) {
  return <span className="rounded-md bg-muted px-1.5 py-px text-[10.5px] font-medium text-muted-foreground tabular">{n.toLocaleString()}</span>
}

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

function Bar({ parts }: { parts: { key: string; n: number; className: string }[] }) {
  const total = parts.reduce((a, p) => a + p.n, 0)
  if (!total) return <div className="h-1.5 rounded-full bg-muted" />
  return (
    <div className="flex h-1.5 gap-px overflow-hidden rounded-full bg-muted" role="img" aria-label={parts.filter((p) => p.n).map((p) => `${p.n} ${p.key}`).join(", ")}>
      {parts.filter((p) => p.n).map((p) => <span key={p.key} className={p.className} style={{ width: `${(p.n / total) * 100}%` }} title={`${p.n} ${p.key}`} />)}
    </div>
  )
}

function Label({ children, icon, className }: { children: ReactNode; icon?: ReactNode; className?: string }) {
  return <p className={cn("flex items-center gap-1.5 text-xs font-medium text-muted-foreground", className)}>{icon}{children}</p>
}

function RiskGauge({ score, band }: { score: number; band: string }) {
  const r = 30, c = 2 * Math.PI * r
  return (
    <div className="flex shrink-0 flex-col items-center" data-testid="risk-score" title={`Risk ${score}/100 (${band})`}>
      <svg width="84" height="84" viewBox="0 0 84 84" className={BAND_TONE[band]} role="img" aria-label={`Risk score ${score} of 100, ${band}`}>
        <circle cx="42" cy="42" r={r} fill="none" stroke="currentColor" strokeOpacity="0.15" strokeWidth="7" />
        <circle cx="42" cy="42" r={r} fill="none" stroke="currentColor" strokeWidth="7" strokeLinecap="round"
          strokeDasharray={`${(score / 100) * c} ${c}`} transform="rotate(-90 42 42)" />
        <text x="42" y="47" textAnchor="middle" className="fill-foreground text-[20px] font-bold tabular-nums">{score}</text>
      </svg>
      <span className={cn("mt-1 text-xs font-medium capitalize", BAND_TONE[band])}>{band} risk</span>
    </div>
  )
}

const CRIT_CHIP: Record<string, string> = {
  critical: "border-sev-critical/40 text-sev-critical",
  high: "border-sev-high/40 text-sev-high",
  medium: "border-border text-muted-foreground",
  low: "border-border text-subtle",
}

function EntityChip({ e, asset }: { e: InvestigationDetail["entities"][number]; asset?: AssetRef }) {
  const chip = (
    <Badge variant="outline" className="font-mono">
      {e.value}{e.alerts > 1 && <span className="text-subtle">×{e.alerts}</span>}
      {asset?.criticality && <span className={cn("ml-1 rounded border px-1 font-sans text-[10px] font-medium", CRIT_CHIP[asset.criticality])}>{asset.criticality}</span>}
    </Badge>
  )
  if (!asset) return chip
  const who = [asset.environment, asset.owner].filter(Boolean).join(" · ")
  return <Link href={`/assets/${asset.id}`} title={`Asset inventory: ${asset.hostname}${who ? ` (${who})` : ""}`}>{chip}</Link>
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
  const list = steps.length ? steps : missing.length ? [] : fallback
  return (
    <div className="grid gap-4">
      {list.length > 0 && (
        <ol className="divide-y rounded-lg border">
          {list.map((s, i) => (
            <li key={i} className="flex gap-3 px-3 py-2.5 text-sm">
              <span className={cn("flex size-5 shrink-0 items-center justify-center rounded-full text-[10.5px] font-semibold tabular", steps.length ? "bg-primary/15 text-primary" : "bg-muted text-muted-foreground")}>{i + 1}</span>
              <span className={cn("leading-snug", !steps.length && "text-muted-foreground")}>{s}</span>
            </li>
          ))}
        </ol>
      )}
      {missing.length > 0 && (
        <div className="rounded-lg border border-sev-medium/30 bg-sev-medium/5 p-3">
          <p className="mb-1.5 flex items-center gap-1.5 text-xs font-semibold text-sev-medium"><CircleHelp className="size-3.5" /> Evidence still missing · {missing.length}</p>
          <ul className="space-y-1">{missing.map((m, i) => <li key={i} className="flex gap-2 text-xs text-muted-foreground"><span className="mt-1.5 size-1 shrink-0 rounded-full bg-sev-medium" />{m}</li>)}</ul>
        </div>
      )}
    </div>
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
