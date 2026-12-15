"use client"

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import Link from "next/link"
import { useSearchParams } from "next/navigation"
import { useState, type ReactNode } from "react"
import { ArrowRight, Brain, Filter, Gauge, Inbox, Loader2, Plus, Search, ShieldCheck, Trash2, TrendingUp } from "lucide-react"
import { toast } from "sonner"

import { FormError } from "@/components/auth/form-bits"
import { AlertStatusBadge, SeverityBadge } from "@/components/soc-operations/alerts/severity-badge"
import { ConfirmDialog } from "@/components/common/confirm-dialog"
import { PageHeader } from "@/components/layout/page-header"
import { fmt, RankedBars, SegmentedBar } from "@/components/reporting/dashboard/charts"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { ErrorState, LoadingState } from "@/components/ui/states"
import { Switch } from "@/components/ui/switch"
import { Textarea } from "@/components/ui/textarea"
import { api, errorLines } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import { formatRelative } from "@/lib/format"
import type { AlertItem } from "@/lib/integrations"
import { cn } from "@/lib/utils"

interface Stage { key: string; label: string; count: number; detail: string }
interface Overview {
  days: number
  received: number
  stages: Stage[]
  methods: Record<string, number>
  orchestrated: number
  assessments: Record<string, number>
  verdicts: Record<string, number>
  ai_used: number
  avg_confidence: number | null
  dispositions: Record<string, number>
  by_source: { vendor: string; alerts: number }[]
  last_triage_at: string | null
  patterns: { enabled: number }
}
interface Criteria { rule_id?: string; title_contains?: string; asset?: string; source_vendor?: string; entity?: string }
interface Pattern {
  id: string; name: string; verdict: "false_positive" | "true_positive"; criteria: Criteria; note: string | null
  enabled: boolean; origin: string; hits: number; last_hit_at: string | null; expires_at: string | null; created_at: string
}
interface HistoryRow { id: string; title: string; severity: string; asset: string | null; source: string; rule_id: string | null; status: string; method: string; pattern: string | null; run_id: string | null; ingested_at: string; prescore: number | null; prescore_reasons: string[] | null }
interface Settings { promote_prescore: number | null; auto_ticket: "off" | "needs_investigation" | "confident"; auto_ticket_min_severity: "low" | "medium" | "high" | "critical"; auto_case?: boolean; ai_conclude?: "off" | "confident" | "always" }
interface Preview { matched_7d: number; by_severity: Record<string, number>; critical_kept: number; would_close: number; samples: { id: string; title: string; asset: string | null; severity: string }[]; capped: boolean }

const STAGE_ICON: Record<string, typeof Inbox> = { ingest: Inbox, patterns: Filter, threshold: Gauge, ai_triage: Brain, escalation: TrendingUp }
const METHOD_LABEL: Record<string, string> = {
  fp_pattern: "Known false positive", tp_pattern: "Known true positive", below_threshold: "Below threshold",
  orchestrated: "AI triage", run_limit: "Run limit reached",
  other_sources: "Detections (Sigma / analytics)", unrecorded: "Not recorded (ingested before Auto Triage)",
  prescore: "Promoted by pre-score",
}
const ASSESSMENT_LABEL: Record<string, string> = {
  needs_investigation: "Needs investigation", low_priority_review: "Low-priority review", inconclusive: "Inconclusive",
}
const CRIT_LABEL: Record<keyof Criteria, string> = { rule_id: "Rule ID", title_contains: "Title contains", asset: "Asset (wildcards: web-*)", source_vendor: "Source", entity: "Entity value (IP, user, hash…)" }

export function TriageView() {
  const params = useSearchParams()
  const { can } = useAuth()
  const [tab, setTab] = useState<"overview" | "patterns" | "history" | "configuration">(params.get("tab") === "patterns" ? "patterns" : "overview")
  const [days, setDays] = useState(7)
  const ov = useQuery({ queryKey: ["triage", "overview", days], queryFn: () => api<Overview>("/triage/overview", { query: { days } }), placeholderData: (p) => p, refetchInterval: 60_000 })
  const prefill = params.get("rule_id") ? { rule_id: params.get("rule_id") ?? "", asset: params.get("asset") ?? "", source_vendor: params.get("source") ?? "" } : null
  const [editing, setEditing] = useState<Pattern | "new" | null>(prefill ? "new" : null)

  return (
    <>
      <PageHeader title="Auto Triage"
        description="Every alert goes through the same pipeline: known patterns from your analysts, the severity threshold, then AI triage and escalation. All figures are counted from stored alerts and orchestration runs."
        actions={can("alerts.close") && <Button size="sm" onClick={() => { setTab("patterns"); setEditing("new") }}><Plus className="size-3.5" /> New pattern</Button>} />
      <div className="mb-5 flex flex-wrap items-end gap-2 border-b">
        <div className="flex gap-5" role="tablist">
          {(["overview", "patterns", "history", "configuration"] as const).map((t) => (
            <button key={t} type="button" role="tab" aria-selected={tab === t} onClick={() => setTab(t)}
              className={cn("-mb-px border-b-2 px-0.5 pt-1 pb-2.5 text-sm capitalize transition-colors", tab === t ? "border-primary font-medium text-foreground" : "border-transparent text-muted-foreground hover:text-foreground")}>{t}</button>
          ))}
        </div>
        {tab === "overview" && (
          <div className="mb-2 ml-auto flex rounded-lg border bg-background p-0.5 text-xs" role="radiogroup" aria-label="Period">
            {[1, 7, 30].map((d) => (
              <button key={d} type="button" role="radio" aria-checked={days === d} onClick={() => setDays(d)}
                className={cn("rounded-md px-2.5 py-1", days === d ? "bg-secondary font-medium text-foreground" : "text-muted-foreground hover:text-foreground")}>{d === 1 ? "24 h" : `${d} d`}</button>
            ))}
          </div>
        )}
      </div>
      {tab === "overview" && (ov.isPending ? <LoadingState /> : ov.isError ? <ErrorState error={ov.error} onRetry={() => void ov.refetch()} /> : <OverviewTab o={ov.data} />)}
      {tab === "patterns" && <PatternsTab onEdit={setEditing} />}
      {tab === "history" && <HistoryTab />}
      {tab === "configuration" && <ConfigTab />}
      {editing && <PatternDialog pattern={editing === "new" ? null : editing} prefill={editing === "new" ? prefill : null} onClose={() => setEditing(null)} />}
    </>
  )
}

function Card({ title, hint, children, className }: { title: string; hint?: string; children: ReactNode; className?: string }) {
  return (
    <section className={cn("overflow-hidden rounded-lg border bg-card", className)}>
      <div className="border-b px-5 py-3.5">
        <h2 className="text-sm font-semibold">{title}</h2>
        {hint && <p className="mt-0.5 text-xs text-muted-foreground">{hint}</p>}
      </div>
      <div className="p-5">{children}</div>
    </section>
  )
}

const STAGE_TONE: Record<string, { bar: string; chip: string }> = {
  threshold: { bar: "bg-foreground/30", chip: "border-border bg-muted/40 text-muted-foreground" },
}

function OverviewTab({ o }: { o: Overview }) {
  const closedByPattern = o.methods.fp_pattern
  const tracked = o.received - (o.methods.unrecorded ?? 0)
  const autoShare = tracked ? Math.round(((closedByPattern + o.methods.below_threshold) / tracked) * 100) : 0
  const aiCount = o.stages.find((s) => s.key === "ai_triage")?.count ?? 0
  const escCount = o.stages.find((s) => s.key === "escalation")?.count ?? 0
  const share = (n: number) => (o.received ? (n / o.received) * 100 : 0)
  const tiles: [string, ReactNode, string, number, string][] = [
    ["Alerts received", fmt(o.received), `last ${o.days === 1 ? "24 hours" : `${o.days} days`}`, o.received ? 100 : 0, "bg-primary"],
    ["Handled without an analyst", tracked ? `${autoShare}%` : "—", tracked ? `${fmt(closedByPattern)} known FP · ${fmt(o.methods.below_threshold)} below threshold` : "no alert with a recorded stage yet", autoShare, "bg-emerald-500"],
    ["AI triage", fmt(aiCount), `${o.ai_used} with an AI verdict${o.avg_confidence != null ? ` · avg confidence ${Math.round(o.avg_confidence * 100)}%` : ""}`, share(aiCount), "bg-ai"],
    ["Escalated", fmt(escCount), "sent on to investigation", share(escCount), "bg-sev-high"],
  ]
  const maxStage = Math.max(1, ...o.stages.map((s) => s.count))
  return (
    <div className="flex flex-col gap-4">
      <div className="grid overflow-hidden rounded-lg border bg-card sm:grid-cols-2 xl:grid-cols-4 [&>*]:border-border max-xl:[&>*:nth-child(n+3)]:border-t sm:[&>*:nth-child(even)]:border-l xl:[&>*:not(:first-child)]:border-l max-sm:[&>*:not(:first-child)]:border-t">
        {tiles.map(([l, v, sub]) => (
          <div key={l} className="flex min-w-0 flex-col gap-2 px-5 py-4">
            <p className="text-xs font-medium text-muted-foreground">{l}</p>
            <p className="text-2xl leading-none font-semibold tabular">{v}</p>
            <p className="truncate text-[11px] text-muted-foreground" title={sub}>{sub}</p>
          </div>
        ))}
      </div>
      <Card title="Triage pipeline" hint="What happened to each alert, stage by stage">
        <ol className="grid gap-3 md:grid-cols-5" data-testid="triage-pipeline">
          {o.stages.map((s, i) => {
            const Icon = STAGE_ICON[s.key] ?? Inbox
            return (
              <li key={s.key} className="relative flex flex-col gap-2 rounded-lg border bg-background p-3.5">
                <span className="flex items-center gap-2">
                  <span className={cn("flex size-7 items-center justify-center rounded-md border", (STAGE_TONE[s.key] ?? STAGE_TONE.threshold).chip)}><Icon className="size-3.5" /></span>
                  <span className="min-w-0 leading-tight"><span className="block text-xs font-medium text-muted-foreground">Stage {i}</span><span className="block truncate text-xs font-medium">{s.label}</span></span>
                </span>
                <span className="text-2xl leading-none font-semibold tabular">{fmt(s.count)}</span>
                <span className="h-1 overflow-hidden rounded-full bg-muted"><span className={cn("block h-full rounded-full", (STAGE_TONE[s.key] ?? STAGE_TONE.threshold).bar)} style={{ width: `${(s.count / maxStage) * 100}%` }} /></span>
                <span className="text-[11px] leading-snug text-muted-foreground">{s.detail}</span>
                {i < o.stages.length - 1 && <span className="absolute top-1/2 -right-[13px] z-10 hidden size-5 -translate-y-1/2 items-center justify-center rounded-full border bg-card md:flex" aria-hidden><ArrowRight className="size-3 text-muted-foreground" /></span>}
              </li>
            )
          })}
        </ol>
        <p className="mt-4 flex items-center gap-1.5 rounded-md bg-muted/40 px-3 py-2 text-[11px] text-muted-foreground"><ShieldCheck className="size-3.5 shrink-0 text-emerald-500" /> Critical alerts are never auto-closed by a pattern; they always reach AI triage. {o.last_triage_at && <>Last triage run {formatRelative(o.last_triage_at)}.</>}</p>
      </Card>
      <div className="grid gap-4 lg:grid-cols-3">
        <Card title="Decided by" hint="The stage that handled each alert">
          <RankedBars valueLabel="alerts" rows={Object.entries(o.methods).filter(([, n]) => n > 0).sort((a, b) => b[1] - a[1]).map(([k, n]) => ({ key: k, label: METHOD_LABEL[k] ?? k, value: n }))} />
          {Object.values(o.methods).every((n) => !n) && <p className="text-xs text-muted-foreground">No alerts in this period.</p>}
        </Card>
        <Card title="AI triage outcome" hint="Assessment of the triage analyst">
          {Object.keys(o.assessments).length ? (
            <SegmentedBar parts={Object.entries(o.assessments).map(([k, n], i) => ({ key: k, label: ASSESSMENT_LABEL[k] ?? k.replace(/_/g, " "), value: n, color: ["var(--sev-ramp-3)", "var(--sev-ramp-1)", "var(--sev-ramp-info)", "var(--chart-mark)"][i % 4] }))} />
          ) : <p className="text-xs text-muted-foreground">No AI triage in this period.</p>}
          {Object.keys(o.verdicts).length > 0 && (
            <dl className="mt-3 divide-y border-t text-xs">
              {Object.entries(o.verdicts).map(([k, n]) => <div key={k} className="flex justify-between py-1.5"><dt className="text-muted-foreground">AI verdict {k.replace(/_/g, " ")}</dt><dd className="tabular font-medium">{n}</dd></div>)}
            </dl>
          )}
        </Card>
        <Card title="Sources" hint="Alerts per connected source">
          {o.by_source.length ? <RankedBars valueLabel="alerts" rows={o.by_source.map((s) => ({ key: s.vendor, label: <span className="capitalize">{s.vendor}</span>, value: s.alerts }))} /> : <p className="text-xs text-muted-foreground">No sources reported alerts.</p>}
        </Card>
      </div>
    </div>
  )
}

function critText(c: Criteria) {
  return (Object.keys(CRIT_LABEL) as (keyof Criteria)[]).filter((k) => c[k]).map((k) => `${k === "title_contains" ? "title ∋" : k.replace("_", " ")} ${c[k]}`).join(" · ")
}

function PatternsTab({ onEdit }: { onEdit: (p: Pattern) => void }) {
  const { can } = useAuth()
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ["triage", "patterns"], queryFn: () => api<Pattern[]>("/triage/patterns") })
  const [del, setDel] = useState<Pattern | null>(null)
  const toggle = useMutation({
    mutationFn: (p: Pattern) => api(`/triage/patterns/${p.id}`, { method: "PUT", body: { name: p.name, verdict: p.verdict, criteria: p.criteria, note: p.note, enabled: !p.enabled } }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["triage"] }),
    onError: (e) => toast.error(errorLines(e).join("; ")),
  })
  const remove = useMutation({
    mutationFn: (p: Pattern) => api(`/triage/patterns/${p.id}`, { method: "DELETE" }),
    onSuccess: () => { setDel(null); toast.success("Pattern deleted"); void qc.invalidateQueries({ queryKey: ["triage"] }) },
  })
  if (q.isPending) return <LoadingState />
  if (q.isError) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />
  return (
    <>
      <p className="mb-3 max-w-3xl text-xs text-muted-foreground">Patterns are your analysts&apos; memory. A <b>known false positive</b> closes matching alerts at ingest (except critical ones). A <b>known true positive</b> sends matching alerts to AI triage even below the severity threshold. Test a pattern against the last 7 days before saving it.</p>
      {q.data.length === 0 ? (
        <p className="rounded-lg border border-dashed px-4 py-10 text-center text-sm text-muted-foreground">No patterns yet. Create one here, or from an alert with <b>Remember as pattern</b>.</p>
      ) : (
        <div className="overflow-hidden rounded-lg border bg-card">
          <table className="w-full text-xs" data-testid="triage-patterns">
            <thead className="border-b bg-muted/30 text-left text-xs text-muted-foreground"><tr><th className="px-4 py-2.5 font-medium">Pattern</th><th className="font-medium">Match</th><th className="text-right font-medium">Hits</th><th className="font-medium">Last hit</th><th className="px-4 text-right font-medium">Enabled</th></tr></thead>
            <tbody>
              {q.data.map((p) => (
                <tr key={p.id} className="border-t hover:bg-muted/30">
                  <td className="px-4 py-2.5">
                    <button type="button" className="font-medium hover:underline" onClick={() => onEdit(p)} disabled={!can("alerts.close")}>{p.name}</button>{" "}
                    <Badge variant={p.verdict === "false_positive" ? "success" : "critical"}>{p.verdict === "false_positive" ? "known FP" : "known TP"}</Badge>
                    {p.expires_at && <span className="ml-1 text-[11px] text-subtle">expires {formatRelative(p.expires_at)}</span>}
                    {p.note && <span className="block max-w-md truncate text-[11px] text-subtle">{p.note}</span>}
                  </td>
                  <td className="font-mono text-[11px] text-muted-foreground">{critText(p.criteria)}</td>
                  <td className="text-right tabular">{fmt(p.hits)}</td>
                  <td className="text-muted-foreground">{p.last_hit_at ? formatRelative(p.last_hit_at) : "never"}</td>
                  <td className="px-4">
                    <span className="flex items-center justify-end gap-2">
                      <Switch checked={p.enabled} disabled={!can("alerts.close") || toggle.isPending} onCheckedChange={() => toggle.mutate(p)} aria-label={`Enable ${p.name}`} />
                      {can("alerts.close") && <button type="button" aria-label={`Delete ${p.name}`} onClick={() => setDel(p)}><Trash2 className="size-3.5 text-muted-foreground hover:text-sev-critical" /></button>}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <ConfirmDialog open={del !== null} onOpenChange={(o) => !o && setDel(null)} title="Delete pattern" destructive confirmLabel="Delete"
        description={<>New alerts matching <b>{del?.name}</b> will go through the normal pipeline again. Alerts it already closed stay closed.</>}
        onConfirm={async () => { if (del) await remove.mutateAsync(del) }} />
    </>
  )
}

function HistoryTab() {
  const [method, setMethod] = useState<string>("")
  const q = useQuery({ queryKey: ["triage", "history", method], queryFn: () => api<HistoryRow[]>("/triage/history", { query: { method: method || undefined, limit: 100 } }) })
  return (
    <>
      <div className="mb-3 flex flex-wrap gap-1.5">
        {["", "fp_pattern", "tp_pattern", "prescore", "below_threshold", "orchestrated", "run_limit"].map((m) => (
          <button key={m || "all"} type="button" onClick={() => setMethod(m)} className={cn("rounded-full border px-2.5 py-1 text-xs transition-colors", method === m ? "border-primary/50 bg-primary/10 font-medium text-foreground" : "bg-background text-muted-foreground hover:text-foreground")}>{m ? METHOD_LABEL[m] : "All"}</button>
        ))}
      </div>
      {q.isPending ? <LoadingState /> : q.isError ? <ErrorState error={q.error} /> : q.data.length === 0 ? (
        <p className="rounded-lg border border-dashed px-4 py-10 text-center text-sm text-muted-foreground">No alerts went through the pipeline yet. Alerts ingested before this version have no recorded stage.</p>
      ) : (
        <div className="overflow-hidden rounded-lg border bg-card">
          <table className="w-full text-xs">
            <thead className="border-b bg-muted/30 text-left text-xs text-muted-foreground"><tr><th className="px-4 py-2.5 font-medium">Alert</th><th className="font-medium">Severity</th><th className="font-medium">Pre-score</th><th className="font-medium">Decided by</th><th className="font-medium">Status</th><th className="px-4 font-medium">Ingested</th></tr></thead>
            <tbody>
              {q.data.map((r) => (
                <tr key={r.id} className="border-t hover:bg-muted/30">
                  <td className="max-w-md px-4 py-2.5"><Link href={`/alerts/${r.id}`} className="block truncate hover:underline">{r.title}</Link><span className="text-[11px] text-subtle">{r.source} · rule {r.rule_id ?? "—"} · {r.asset ?? "no asset"}</span></td>
                  <td><SeverityBadge severity={r.severity as AlertItem["severity"]} /></td>
                  <td>{r.prescore != null ? <span title={(r.prescore_reasons ?? []).join("\n")} className={cn("rounded px-1.5 py-0.5 tabular font-medium", r.prescore >= 75 ? "bg-sev-critical/15 text-sev-critical" : r.prescore >= 50 ? "bg-sev-high/15 text-sev-high" : "bg-muted text-muted-foreground")}>{r.prescore}</span> : <span className="text-subtle">—</span>}</td>
                  <td>{METHOD_LABEL[r.method] ?? r.method}{r.pattern && <span className="block text-[11px] text-subtle">{r.pattern}</span>}{r.run_id && <Link className="block text-[11px] text-primary hover:underline" href={`/ai/executions/${r.run_id}`}>orchestration run</Link>}</td>
                  <td><AlertStatusBadge status={r.status as AlertItem["status"]} /></td>
                  <td className="px-4 text-muted-foreground">{formatRelative(r.ingested_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  )
}

function PatternDialog({ pattern, prefill, onClose }: { pattern: Pattern | null; prefill: Criteria | null; onClose: () => void }) {
  const qc = useQueryClient()
  const [name, setName] = useState(pattern?.name ?? (prefill?.rule_id ? `Rule ${prefill.rule_id}${prefill.asset ? ` on ${prefill.asset}` : ""}` : ""))
  const [verdict, setVerdict] = useState<Pattern["verdict"]>(pattern?.verdict ?? "false_positive")
  const [crit, setCrit] = useState<Criteria>(pattern?.criteria ?? prefill ?? {})
  const [note, setNote] = useState(pattern?.note ?? "")
  const [expires, setExpires] = useState<string>("")
  const [errors, setErrors] = useState<string[] | null>(null)
  const [preview, setPreview] = useState<Preview | null>(null)
  const body = { verdict, criteria: Object.fromEntries(Object.entries(crit).filter(([, v]) => v)) }
  const test = useMutation({
    mutationFn: () => api<Preview>("/triage/patterns/preview", { method: "POST", body }),
    onSuccess: (p) => { setPreview(p); setErrors(null) },
    onError: (e) => setErrors(errorLines(e)),
  })
  const save = useMutation({
    mutationFn: () => api(pattern ? `/triage/patterns/${pattern.id}` : "/triage/patterns", {
      method: pattern ? "PUT" : "POST",
      body: { ...body, name, note: note || null, enabled: pattern?.enabled ?? true, expires_in_days: expires ? Number(expires) : null },
    }),
    onSuccess: () => { toast.success(pattern ? "Pattern updated" : "Pattern saved"); void qc.invalidateQueries({ queryKey: ["triage"] }); onClose() },
    onError: (e) => setErrors(errorLines(e)),
  })
  const set = (k: keyof Criteria, v: string) => { setCrit((c) => ({ ...c, [k]: v })); setPreview(null) }
  return (
    <Dialog open onOpenChange={(o) => !o && !save.isPending && onClose()}>
      <DialogContent className="sm:max-w-xl">
        <DialogHeader>
          <DialogTitle>{pattern ? "Edit pattern" : "New triage pattern"}</DialogTitle>
          <DialogDescription>Matches new alerts at ingest. All filled fields must match; a rule ID or a title fragment is required.</DialogDescription>
        </DialogHeader>
        <div className="grid grid-cols-2 gap-2" role="radiogroup" aria-label="Verdict">
          {([["false_positive", "Known false positive", "Close matching alerts automatically (never critical ones)"], ["true_positive", "Known true positive", "Always send matching alerts to AI triage"]] as const).map(([v, l, d]) => (
            <button key={v} type="button" role="radio" aria-checked={verdict === v} onClick={() => { setVerdict(v); setPreview(null) }}
              className={cn("rounded-md border px-3 py-2 text-left", verdict === v ? "border-primary bg-primary/10" : "hover:bg-muted")}>
              <span className="block text-sm font-medium">{l}</span><span className="text-[11px] text-muted-foreground">{d}</span>
            </button>
          ))}
        </div>
        <div className="grid gap-2">
          <Label htmlFor="pname">Name</Label>
          <Input id="pname" value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. Nightly backup SSH logins" />
        </div>
        <div className="grid grid-cols-2 gap-2">
          {(Object.keys(CRIT_LABEL) as (keyof Criteria)[]).map((k) => (
            <div key={k} className={cn("grid gap-1", k === "title_contains" && "col-span-2")}>
              <Label htmlFor={`c-${k}`} className="text-xs">{CRIT_LABEL[k]}</Label>
              <Input id={`c-${k}`} className="h-8 text-xs" value={crit[k] ?? ""} onChange={(e) => set(k, e.target.value)} />
            </div>
          ))}
        </div>
        <Textarea aria-label="Note" rows={2} placeholder="Why is this a false / true positive? (shown to other analysts)" value={note} onChange={(e) => setNote(e.target.value)} />
        <div className="flex items-center gap-2 text-xs">
          <Label htmlFor="pexp" className="text-xs">Expires after</Label>
          <Input id="pexp" type="number" min={1} max={365} className="h-8 w-20 text-xs" value={expires} onChange={(e) => setExpires(e.target.value)} placeholder="never" />
          <span className="text-muted-foreground">days (recommended for temporary noise)</span>
        </div>
        <div className="rounded-md border bg-muted/30 px-3 py-2 text-xs" data-testid="pattern-preview">
          <div className="flex items-center gap-2">
            <span className="font-medium">Test against the last 7 days</span>
            <Button size="sm" variant="outline" className="ml-auto h-7" onClick={() => test.mutate()} disabled={test.isPending}>{test.isPending ? <Loader2 className="size-3.5 animate-spin" /> : <Search className="size-3.5" />} Test pattern</Button>
          </div>
          {preview && (
            <div className="mt-2">
              <p>Would have matched <b>{fmt(preview.matched_7d)}</b> alerts{verdict === "false_positive" && <> and closed <b>{fmt(preview.would_close)}</b>{preview.critical_kept > 0 && <> ({preview.critical_kept} critical kept open)</>}</>}.{preview.capped && " (first 5,000 scanned)"}</p>
              {preview.samples.length > 0 && <ul className="mt-1 space-y-0.5 text-[11px] text-muted-foreground">{preview.samples.map((s) => <li key={s.id} className="truncate">· <span className="capitalize">{s.severity}</span> — {s.title}{s.asset && ` (${s.asset})`}</li>)}</ul>}
            </div>
          )}
        </div>
        <FormError lines={errors} />
        <DialogFooter>
          <Button variant="outline" onClick={onClose} disabled={save.isPending}>Cancel</Button>
          <Button onClick={() => save.mutate()} disabled={save.isPending || name.trim().length < 3}>{save.isPending && <Loader2 className="size-4 animate-spin" />} {pattern ? "Save changes" : "Save pattern"}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function ConfigTab() {
  const { can } = useAuth()
  const qc = useQueryClient()
  const manage = can("alerts.close") && can("incidents.create")
  const q = useQuery({ queryKey: ["triage", "settings"], queryFn: () => api<Settings>("/triage/settings") })
  const [draft, setDraft] = useState<Settings | null>(null)
  const v = draft ?? q.data
  const save = useMutation({
    mutationFn: () => api<Settings>("/triage/settings", { method: "PUT", body: v }),
    onSuccess: () => { toast.success("Triage settings saved"); setDraft(null); void qc.invalidateQueries({ queryKey: ["triage"] }) },
    onError: (e) => toast.error(errorLines(e).join("; ")),
  })
  if (q.isPending || !v) return <LoadingState />
  const set = (p: Partial<Settings>) => setDraft({ ...v, ...p })
  return (
    <div className="grid max-w-3xl gap-4" data-testid="triage-config">
      <Card title="Risk pre-score" hint="An explainable 0-100 score computed at ingest from severity, rarity of the rule on the asset, threat-intel matches and high-risk ATT&CK tactics. It is not machine learning: every score lists its reasons.">
        <label className="flex flex-wrap items-center gap-2 text-xs">
          <Switch checked={v.promote_prescore != null} disabled={!manage} onCheckedChange={(on) => set({ promote_prescore: on ? 70 : null })} />
          Send alerts below the severity threshold to AI triage when their pre-score is at least
          <Input type="number" min={40} max={100} aria-label="Promotion threshold" className="h-7 w-16 text-xs" disabled={!manage || v.promote_prescore == null}
            value={v.promote_prescore ?? ""} onChange={(e) => set({ promote_prescore: Number(e.target.value) || null })} />
        </label>
        <p className="mt-2 text-[11px] text-subtle">Catches the rare low-severity alert that matters (first time on a server, IOC match) without sending all low alerts to the AI.</p>
      </Card>
      <Card title="Case management" hint="Every alert that is being or has been investigated goes into a case: when AI triage concludes it needs investigation, when its AI investigation finishes (the report is attached), or when an analyst sets it to investigating. Alerts on the same asset within 24 hours share one case.">
        <label className="flex items-center gap-2 text-xs">
          <Switch checked={v.auto_case !== false} disabled={!manage} onCheckedChange={(on) => set({ auto_case: on })} aria-label="Open cases automatically" />
          Open cases automatically for investigated alerts
        </label>
        <label className="mt-3 flex flex-wrap items-center gap-2 text-xs">When the AI analysis of a case finishes with a verdict,
          <select aria-label="AI concludes cases" className="h-7 rounded-md border bg-background px-1.5" value={v.ai_conclude ?? "confident"} disabled={!manage} onChange={(e) => set({ ai_conclude: e.target.value as Settings["ai_conclude"] })}>
            <option value="confident">conclude it when the AI is confident (medium or high)</option>
            <option value="always">always conclude it</option>
            <option value="off">leave it to the analyst</option>
          </select>
        </label>
        <p className="mt-1.5 text-[11px] text-subtle">AI conclusions are marked “by AI” until an analyst confirms or changes them; inconclusive results always wait for an analyst, and the AI never closes alerts.</p>
      </Card>
      <Card title="Automatic incidents (auto-ticket)" hint="Open an incident when AI triage concludes an alert needs investigation. Alerts on an asset with an open incident from the last 24 hours are linked to it instead.">
        <div className="flex flex-col gap-2 text-xs" role="radiogroup" aria-label="Auto-ticket">
          {([["off", "Off", "Analysts open incidents themselves (default)."], ["confident", "Only when the AI is confident", "Needs investigation, AI verdict suspicious or likely malicious with high confidence."], ["needs_investigation", "Every 'needs investigation'", "Opens more incidents; deduplicated per asset."]] as const).map(([k, l, d]) => (
            <button key={k} type="button" role="radio" aria-checked={v.auto_ticket === k} disabled={!manage} onClick={() => set({ auto_ticket: k })}
              className={cn("rounded-md border px-3 py-2 text-left", v.auto_ticket === k ? "border-primary bg-primary/10" : "hover:bg-muted")}>
              <span className="block font-medium">{l}</span><span className="text-muted-foreground">{d}</span>
            </button>
          ))}
          <label className="mt-1 flex items-center gap-2">Only for alerts of at least
            <select className="h-7 rounded-md border bg-background px-1.5" value={v.auto_ticket_min_severity} disabled={!manage || v.auto_ticket === "off"} onChange={(e) => set({ auto_ticket_min_severity: e.target.value as Settings["auto_ticket_min_severity"] })}>
              {["low", "medium", "high", "critical"].map((x) => <option key={x} value={x}>{x}</option>)}
            </select> severity</label>
        </div>
      </Card>
      {manage && <div><Button size="sm" disabled={!draft || save.isPending} onClick={() => save.mutate()}>{save.isPending && <Loader2 className="size-3.5 animate-spin" />} Save settings</Button></div>}
    </div>
  )
}
