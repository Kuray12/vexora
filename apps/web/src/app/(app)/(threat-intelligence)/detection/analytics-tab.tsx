"use client"

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { ChevronDown, RefreshCw, RotateCcw } from "lucide-react"
import { useState } from "react"
import { toast } from "sonner"

import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { EmptyState, ErrorState, LoadingState } from "@/components/ui/states"
import { Switch } from "@/components/ui/switch"
import { Textarea } from "@/components/ui/textarea"
import { api } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import { formatRelative } from "@/lib/format"
import { toastError } from "@/lib/hooks"
import { cn } from "@/lib/utils"

interface Analytic {
  id: string
  key: string
  title: string
  description: string
  kind: "event_count" | "value_count" | "temporal_ordered" | "novelty" | "spike" | "noise"
  level: string
  techniques: string[]
  events: string[]
  group_by: string[]
  field: string | null
  params: Record<string, number>
  defaults: Record<string, number>
  tunable: Record<string, [number, number]>
  exclusions: Record<string, string[]>
  excludable: string[]
  guidance: string[]
  false_positives: string[]
  enabled: boolean
  for_my_siem: { runnable: boolean; data_available: boolean; reason: string | null }
  mapping: Record<string, { events: Record<string, string>; fields: Record<string, string> }>
  run: { hits_total: number; last_run_at: string | null; last_status: string | null; last_error: string | null } | null
}

interface Suggestion {
  id: string
  analytic: { key: string; title: string } | null
  title: string
  rule_id: string | null
  asset: string | null
  action: "pattern" | "review"
  detail: Record<string, string | number>
  proposal: { criteria?: Record<string, string>; expires_in_days?: number; hint?: string }
  status: string
  first_seen: string
  last_seen: string
}

const KIND_LABEL: Record<Analytic["kind"], string> = {
  event_count: "Threshold",
  value_count: "Distinct count",
  temporal_ordered: "Sequence",
  novelty: "Anomaly: new value",
  spike: "Anomaly: volume spike",
  noise: "Noise tuning",
}
const PARAM_LABEL: Record<string, string> = {
  threshold: "Threshold",
  timespan_minutes: "Window (minutes)",
  learning_days: "Learning period (days)",
  factor: "Std-dev factor",
  min_count: "Minimum count",
  min_alerts: "Minimum alerts",
  window_hours: "Window (hours)",
  min_closed: "Minimum false positives",
  days: "Look-back (days)",
  fp_ratio: "Low-value share (0.5–1)",
}
const FIELD_LABEL: Record<string, string> = { src_ip: "source", user: "account", host: "host", rule_id: "rule", asset: "asset" }
const EXCLUDE_HINT: Record<string, string> = {
  src_ip: "IP addresses or CIDR ranges, e.g. 10.0.0.0/8 (scanners, VPN concentrators)",
  user: "Account names; * as wildcard, e.g. svc_* (service accounts)",
  host: "Host names; * as wildcard, e.g. jump-*",
}
const WHERE_LABEL: Record<string, string> = { analytic: "VEXORA analytic", sigma: "Sigma rule", siem: "SIEM rule" }
const VENDOR_LABEL: Record<string, string> = { wazuh: "Wazuh", elastic: "Elastic", splunk: "Splunk", sentinel: "Microsoft Sentinel", qradar: "IBM QRadar" }
const LEVEL_VARIANT = { critical: "critical", high: "high", medium: "warning", low: "info" } as const

function logic(a: Analytic): string {
  const by = a.group_by.map((g) => FIELD_LABEL[g] ?? g).join(" + ")
  const p = a.params
  switch (a.kind) {
    case "event_count": return `≥ ${p.threshold} ${a.events[0].replace("_", " ")} events per ${by} within ${p.timespan_minutes} min`
    case "value_count": return `≥ ${p.threshold} distinct ${FIELD_LABEL[a.field ?? ""] ?? a.field}s per ${by} within ${p.timespan_minutes} min`
    case "temporal_ordered": return `≥ ${p.threshold} failures then a success from the same ${by} within ${p.timespan_minutes} min`
    case "novelty": return `first ${by} pair not seen during a ${p.learning_days}-day learning period`
    case "spike": return `hourly count per ${by} ≥ max(${p.min_count}, mean + ${p.factor}σ) of a ${p.learning_days}-day baseline`
    case "noise":
      if (a.key === "vx-noise-alert-flood") return `≥ ${p.min_alerts} alerts per ${by} within ${p.window_hours} h`
      if (a.key === "vx-noise-repeated-fp") return `≥ ${p.min_closed} false positives per ${by} in ${p.days} days, ≥ ${Math.round(p.fp_ratio * 100)}% of closed alerts`
      return `≥ ${p.min_alerts} alerts per ${by} within ${p.window_hours} h, ≥ ${Math.round(p.fp_ratio * 100)}% of low value`
  }
}

export function AnalyticsTab() {
  const { can } = useAuth()
  const manage = can("detection.manage")
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ["detection", "analytics"], queryFn: () => api<Analytic[]>("/detection/analytics") })
  const [open, setOpen] = useState<string | null>(null)
  const refresh = () => void qc.invalidateQueries({ queryKey: ["detection", "analytics"] })
  const toggle = useMutation({
    mutationFn: ({ id, enabled }: { id: string; enabled: boolean }) => api(`/detection/analytics/${id}/enabled`, { method: "POST", body: { enabled } }),
    onSuccess: (_, v) => { refresh(); toast.success(v.enabled ? "Analytic enabled: it runs every 5 minutes" : "Analytic disabled") },
    onError: (e) => toastError(e),
  })
  if (q.isPending) return <LoadingState />
  if (q.isError) return <ErrorState error={q.error} />
  const detection = q.data.filter((a) => a.kind !== "noise")
  const noise = q.data.filter((a) => a.kind === "noise")
  const card = (a: Analytic) => (
    <div key={a.id} className="rounded-lg border bg-card">
      <div className="flex items-start gap-3 p-3">
        <Switch aria-label={`${a.enabled ? "Disable" : "Enable"} ${a.title}`} checked={a.enabled} disabled={!manage || toggle.isPending || (!a.enabled && !a.for_my_siem.runnable)}
          onCheckedChange={(v) => toggle.mutate({ id: a.id, enabled: v })} />
        <button type="button" className="min-w-0 flex-1 text-left" onClick={() => setOpen(open === a.id ? null : a.id)}>
          <p className="flex flex-wrap items-center gap-1.5 text-sm font-medium">
            {a.title}
            {a.kind !== "noise" && <Badge variant={LEVEL_VARIANT[a.level as keyof typeof LEVEL_VARIANT] ?? "outline"} className="capitalize">{a.level}</Badge>}
            <Badge variant={a.kind === "noise" ? "ai" : "outline"}>{KIND_LABEL[a.kind]}</Badge>
            {Object.values(a.exclusions).some((v) => v.length > 0) && <Badge variant="outline">{Object.values(a.exclusions).flat().length} exclusions</Badge>}
            {!a.for_my_siem.data_available && <Badge variant="warning" title="No authentication events found in your SIEMs yet">no data yet</Badge>}
            {a.run?.last_status === "learning" && <Badge variant="info">learning</Badge>}
            {a.run?.last_status === "error" && <Badge variant="critical">error</Badge>}
          </p>
          <p className="text-xs text-muted-foreground">{logic(a)}</p>
          {a.run && <p className="text-[11px] text-subtle">{a.run.hits_total} alerts · last run {a.run.last_run_at ? formatRelative(a.run.last_run_at) : "—"}{a.run.last_error && ` · ${a.run.last_error}`}</p>}
        </button>
        <ChevronDown className={cn("mt-1 size-4 shrink-0 text-subtle transition-transform", open === a.id && "rotate-180")} />
      </div>
      {open === a.id && <AnalyticDetail a={a} manage={manage} onChange={refresh} />}
    </div>
  )
  return (
    <div className="flex flex-col gap-3">
      <p className="text-xs text-muted-foreground" data-testid="analytics-intro">
        VEXORA analytics correlate events across time (thresholds, distinct counts, sequences) and learn baselines (new values, volume spikes).
        They are written once against normalised event classes and run on any connected SIEM: Wazuh, Elastic, Splunk, IBM QRadar and Microsoft Sentinel.
        The SIEM does the aggregation; VEXORA only receives grouped counts. Anomaly analytics learn from their own runs before they alert.
        Exclusions on an analytic remove known benign sources, accounts or hosts before an alert is raised.
      </p>
      <TuningPanel />
      {q.data.length === 0 ? <div className="rounded-lg border bg-card"><EmptyState title="No analytics installed" /></div> : (
        <>
          <div className="flex flex-col gap-2" data-testid="analytics-list">{detection.map(card)}</div>
          {noise.length > 0 && (
            <div className="flex flex-col gap-2" data-testid="noise-analytics">
              <p className="mt-2 text-sm font-medium">Noise tuning analytics</p>
              <p className="text-xs text-muted-foreground">They read VEXORA&apos;s own alerts (no SIEM query) and only recommend: nothing is closed or suppressed until an analyst applies a recommendation.</p>
              {noise.map(card)}
            </div>
          )}
        </>
      )}
    </div>
  )
}

function TuningPanel() {
  const { can } = useAuth()
  const decide = can("alerts.close")
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ["detection", "tuning"], queryFn: () => api<Suggestion[]>("/detection/tuning") })
  const refresh = () => void qc.invalidateQueries({ queryKey: ["detection", "tuning"] })
  const scan = useMutation({
    mutationFn: () => api<{ found: Record<string, number> }>("/detection/tuning/scan", { method: "POST" }),
    onSuccess: (r) => { refresh(); const n = Object.values(r.found).reduce((x, y) => x + y, 0); toast.success(n ? `${n} recommendations found` : "No noise found") },
    onError: (e) => toastError(e),
  })
  const act = useMutation({
    mutationFn: ({ id, what }: { id: string; what: "apply" | "dismiss" }) => api(`/detection/tuning/${id}/${what}`, { method: "POST" }),
    onSuccess: (_, v) => { refresh(); toast.success(v.what === "apply" ? "False-positive pattern created (expires in 30 days)" : "Recommendation dismissed") },
    onError: (e) => toastError(e),
  })
  const items = q.data ?? []
  return (
    <div className="rounded-lg border bg-card p-3 text-xs" data-testid="tuning-panel">
      <div className="flex items-center gap-2">
        <p className="text-sm font-medium">Tuning recommendations</p>
        {items.length > 0 && <Badge variant="warning">{items.length} open</Badge>}
        <Button size="xs" variant="outline" className="ml-auto" disabled={scan.isPending} onClick={() => scan.mutate()}>
          <RefreshCw className={cn("size-3", scan.isPending && "animate-spin")} /> Scan now
        </Button>
      </div>
      <p className="mt-1 text-muted-foreground">Found by the noise tuning analytics every detection cycle. Applying one creates a false-positive pattern in Auto Triage, limited to that rule (and asset) and expiring after 30 days; critical alerts are never closed by a pattern.</p>
      {q.isPending ? <LoadingState /> : q.isError ? <ErrorState error={q.error} /> : items.length === 0 ? (
        <p className="mt-2 text-subtle">No open recommendations.</p>
      ) : (
        <ul className="mt-2 divide-y rounded-md border">
          {items.map((s) => (
            <li key={s.id} className="flex flex-col gap-1 p-2 lg:flex-row lg:items-center lg:gap-3">
              <div className="min-w-0 flex-1">
                <p className="flex flex-wrap items-center gap-1.5 font-medium">
                  {s.analytic && <Badge variant="ai">{s.analytic.title}</Badge>}
                  <span className="break-all">{s.title}</span>
                </p>
                <p className="text-subtle">
                  rule <span className="font-mono">{s.rule_id}</span>{s.asset && <> · asset <span className="font-mono">{s.asset}</span></>}
                  {s.detail.where && ` · ${WHERE_LABEL[String(s.detail.where)] ?? s.detail.where}`} · seen {formatRelative(s.last_seen)}
                </p>
                {s.action === "pattern" && s.proposal.criteria && <p className="text-muted-foreground">Proposed pattern: false positive when {Object.entries(s.proposal.criteria).map(([k, v]) => `${k.replace("_", " ")} = ${v}`).join(" and ")}</p>}
                {s.proposal.hint && <p className="text-muted-foreground">{s.proposal.hint}</p>}
              </div>
              {decide && (
                <span className="flex shrink-0 gap-1">
                  {s.action === "pattern" && <Button size="xs" variant="outline" disabled={act.isPending} onClick={() => act.mutate({ id: s.id, what: "apply" })}>Apply pattern</Button>}
                  <Button size="xs" variant="ghost" disabled={act.isPending} onClick={() => act.mutate({ id: s.id, what: "dismiss" })}>Dismiss</Button>
                </span>
              )}
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}

function AnalyticDetail({ a, manage, onChange }: { a: Analytic; manage: boolean; onChange: () => void }) {
  const [draft, setDraft] = useState<Record<string, string>>(Object.fromEntries(Object.entries(a.params).map(([k, v]) => [k, String(v)])))
  const [ex, setEx] = useState<Record<string, string>>(Object.fromEntries(a.excludable.map((f) => [f, (a.exclusions[f] ?? []).join("\n")])))
  const save = useMutation({
    mutationFn: () => api(`/detection/analytics/${a.id}/params`, { method: "PATCH", body: Object.fromEntries(Object.entries(draft).map(([k, v]) => [k, Number(v)])) }),
    onSuccess: () => { onChange(); toast.success("Parameters saved") },
    onError: (e) => toastError(e),
  })
  const saveEx = useMutation({
    mutationFn: () => api(`/detection/analytics/${a.id}/exclusions`, { method: "PUT", body: Object.fromEntries(Object.entries(ex).map(([k, v]) => [k, v.split(/[\n,]/).map((x) => x.trim()).filter(Boolean)])) }),
    onSuccess: () => { onChange(); toast.success("Exclusions saved") },
    onError: (e) => toastError(e),
  })
  const reset = useMutation({
    mutationFn: () => api<Analytic>(`/detection/analytics/${a.id}/reset`, { method: "POST" }),
    onSuccess: (r) => { setDraft(Object.fromEntries(Object.entries(r.params).map(([k, v]) => [k, String(v)]))); onChange(); toast.success("Defaults restored") },
    onError: (e) => toastError(e),
  })
  const tuned = Object.entries(a.params).some(([k, v]) => a.defaults[k] !== v)
  return (
    <div className="grid gap-4 border-t p-3 text-xs lg:grid-cols-2" data-testid="analytic-detail">
      <div className="space-y-2">
        <p className="text-muted-foreground">{a.description}</p>
        {a.techniques.length > 0 && <p><span className="text-subtle">ATT&amp;CK: </span><span className="font-mono">{a.techniques.join(", ")}</span></p>}
        <div><p className="font-medium">Parameters {tuned && <Badge variant="outline">tuned</Badge>}</p>
          <div className="mt-1 flex flex-wrap items-end gap-2">
            {Object.keys(a.params).map((k) => (
              <label key={k} className="flex flex-col gap-0.5"><span className="text-subtle">{PARAM_LABEL[k] ?? k} <span className="text-[10px]">({a.tunable[k]?.[0]}–{a.tunable[k]?.[1]})</span></span>
                <Input aria-label={PARAM_LABEL[k] ?? k} type="number" step={k === "factor" ? "0.5" : k === "fp_ratio" ? "0.05" : "1"} className="h-8 w-28 text-xs" disabled={!manage} value={draft[k] ?? ""} onChange={(e) => setDraft({ ...draft, [k]: e.target.value })} />
              </label>
            ))}
            {manage && <Button size="sm" variant="outline" disabled={save.isPending} onClick={() => save.mutate()}>Save</Button>}
            {manage && tuned && <Button size="sm" variant="ghost" disabled={reset.isPending} onClick={() => reset.mutate()}><RotateCcw className="size-3.5" /> Defaults</Button>}
          </div>
        </div>
        {a.excludable.length > 0 && (
          <div data-testid="analytic-exclusions">
            <p className="font-medium">Exclusions (false-positive reduction)</p>
            <p className="text-subtle">Findings whose {a.excludable.map((f) => FIELD_LABEL[f] ?? f).join(" or ")} matches are not alerted. Empty or placeholder values (&quot;-&quot;, unknown) are never alerted.</p>
            {a.excludable.map((f) => (
              <label key={f} className="mt-1 flex flex-col gap-0.5"><span className="text-subtle">{FIELD_LABEL[f] ?? f}: {EXCLUDE_HINT[f]}</span>
                <Textarea aria-label={`Excluded ${FIELD_LABEL[f] ?? f}`} rows={3} className="font-mono text-xs" disabled={!manage} placeholder="one per line" value={ex[f] ?? ""} onChange={(e) => setEx({ ...ex, [f]: e.target.value })} />
              </label>
            ))}
            {manage && <Button size="sm" variant="outline" className="mt-1" disabled={saveEx.isPending} onClick={() => saveEx.mutate()}>Save exclusions</Button>}
          </div>
        )}
        <div><p className="font-medium">Recommended response</p><ol className="ml-4 list-decimal space-y-0.5 text-muted-foreground">{a.guidance.map((g) => <li key={g}>{g}</li>)}</ol></div>
        {a.false_positives.length > 0 && <p><span className="text-subtle">Known false positives: </span>{a.false_positives.join("; ")}</p>}
      </div>
      {a.kind === "noise" ? (
        <div className="text-muted-foreground">
          <p className="mb-1 font-medium text-foreground">How it works</p>
          <p>Counts VEXORA&apos;s own alerts in the database; alerts already closed by a false-positive pattern are left out, so an applied recommendation does not keep coming back. Results appear under Tuning recommendations above.</p>
        </div>
      ) : (
        <div>
          <p className="mb-1 font-medium">How it maps to each SIEM</p>
          <div className="space-y-1.5">
            {Object.entries(a.mapping).map(([v, m]) => (
              <div key={v} className="rounded-sm border p-1.5">
                <p className="font-medium">{VENDOR_LABEL[v] ?? v}</p>
                {Object.entries(m.events).map(([e, qtext]) => <p key={e} className="font-mono text-[11px] break-all"><span className="text-subtle">{e}: </span>{qtext}</p>)}
                <p className="font-mono text-[11px]"><span className="text-subtle">fields: </span>{Object.entries(m.fields).map(([f, x]) => `${FIELD_LABEL[f] ?? f}=${x}`).join(", ")}</p>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  )
}
