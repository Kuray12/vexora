"use client"

import { useQuery } from "@tanstack/react-query"
import Link from "next/link"
import { useParams } from "next/navigation"
import { ArrowLeft, ArrowUpRight, Bookmark, Brain, Check, Copy, Siren } from "lucide-react"
import { useState, type ReactNode } from "react"

import { AlertStatusBadge, SeverityBadge, type AlertStatus } from "@/components/soc-operations/alerts/severity-badge"
import { StatusControl } from "@/components/soc-operations/alerts/status-control"
import { AssetContext } from "@/components/soc-operations/assets/asset-ui"
import { RunStatusBadge } from "@/components/ai-intelligence/orchestration/status-badges"
import { AI_ASSESSMENT } from "@/components/ai-intelligence/ai-report"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Panel } from "@/components/ui/panel"
import { ErrorState, LoadingState } from "@/components/ui/states"
import { api } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import { formatDateTime, formatRelative } from "@/lib/format"
import type { AlertDetail } from "@/lib/integrations"
import type { RunStatus } from "@/lib/orchestration"
import { cn } from "@/lib/utils"

const SEV_TILE: Record<string, string> = {
  critical: "border-sev-critical/40 bg-sev-critical/10 text-sev-critical",
  high: "border-sev-high/40 bg-sev-high/10 text-sev-high",
  medium: "border-sev-medium/40 bg-sev-medium/10 text-sev-medium",
  low: "border-sev-low/40 bg-sev-low/10 text-sev-low",
  informational: "border-border bg-muted text-muted-foreground",
}
const SEV_SHORT: Record<string, string> = { critical: "CRIT", high: "HIGH", medium: "MED", low: "LOW", informational: "INFO" }

export function AlertDetailView() {
  const { id } = useParams<{ id: string }>()
  const { can } = useAuth()
  const q = useQuery({ queryKey: ["alerts", id], queryFn: () => api<AlertDetail>(`/alerts/${id}`) })
  if (q.isPending) return <LoadingState />
  if (q.isError) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />
  const a = q.data
  const types = [...new Set(a.entities.map((e) => e.type))]
  const t = a.triage
  const assess = t?.assessment ? AI_ASSESSMENT[t.assessment] : undefined

  return (
    <div className="flex flex-col gap-5">
      <Button variant="ghost" size="sm" asChild className="-mb-2 -ml-2 self-start text-muted-foreground">
        <Link href="/alerts"><ArrowLeft className="size-3.5" /> Alerts</Link>
      </Button>

      <section className="relative overflow-hidden rounded-lg border bg-card" data-testid="alert-header">
        <div className="relative flex flex-col gap-5 p-6 lg:flex-row lg:items-start">
          <div className={cn("flex size-[72px] shrink-0 flex-col items-center justify-center rounded-lg border", SEV_TILE[a.severity] ?? SEV_TILE.informational)}>
            <Siren className="size-5" aria-hidden />
            <span className="mt-1 text-[11px] font-bold tracking-wider">{SEV_SHORT[a.severity] ?? a.severity}</span>
          </div>
          <div className="min-w-0 flex-1">
            <p className="flex min-w-0 items-center gap-2 text-xs text-muted-foreground">
              <span className="truncate">{a.connector_name ?? `${a.source_vendor} / ${a.source_product}`}</span>
              <span aria-hidden className="text-subtle">/</span><span>Alert</span>
            </p>
            <h1 className="mt-1 max-w-5xl text-2xl leading-tight font-semibold tracking-tight break-words">{a.title}</h1>
            <div className="mt-3 flex flex-wrap items-center gap-1.5">
              <SeverityBadge severity={a.severity} />
              <Badge variant="outline" title="Severity as sent by the source">source: {a.source_severity}</Badge>
              <AlertStatusBadge status={a.status} />
              {assess && <span className={cn("rounded-md border px-1.5 py-0.5 text-[11px] font-medium", assess.chip)}>AI: {assess.label}</span>}
              <span className="ml-1 text-xs text-muted-foreground" title={formatDateTime(a.event_time)}>Event {formatRelative(a.event_time)}{a.asset && <> on <span className="font-mono text-foreground">{a.asset}</span></>}</span>
            </div>
            <p className="mt-2 font-mono text-[11px] text-subtle">{a.source_ref}</p>
          </div>
          {can("alerts.close") && a.rule_id && (
            <Button variant="outline" asChild className="shrink-0">
              <Link href={`/triage?tab=patterns&rule_id=${encodeURIComponent(a.rule_id)}&asset=${encodeURIComponent(a.asset ?? "")}&source=${encodeURIComponent(a.source_vendor)}`}><Bookmark className="size-4" /> Remember as pattern</Link>
            </Button>
          )}
        </div>
        <div className="relative grid grid-cols-2 divide-x border-t md:grid-cols-4 [&>*:nth-child(n+3)]:border-t md:[&>*:nth-child(n+3)]:border-t-0">
          <Signal label="Pre-score" value={a.prescore ?? "—"} sub={a.prescore != null ? (a.prescore_reasons ?? []).join(" · ") || "no reasons recorded" : "not scored"}>
            <div className="h-1.5 overflow-hidden rounded-full bg-muted"><div className={cn("h-full rounded-full", (a.prescore ?? 0) >= 75 ? "bg-sev-critical" : (a.prescore ?? 0) >= 50 ? "bg-sev-high" : "bg-sev-medium")} style={{ width: `${a.prescore ?? 0}%` }} /></div>
          </Signal>
          <Signal label="Rule" value={<span className="font-mono text-lg">{a.rule_id ?? "—"}</span>} sub={`level ${a.source_level ?? "?"} · ${a.category}`} />
          <Signal label="Entities" value={a.entities.length} sub={types.map((x) => `${a.entities.filter((e) => e.type === x).length} ${x}`).join(" · ") || "none extracted"} />
          <Signal label="ATT&CK" value={a.mitre_techniques.length} sub={a.mitre_techniques.length ? a.mitre_techniques.join(", ") : "none tagged by source rule"} />
        </div>
      </section>

      <div className="grid gap-6 xl:grid-cols-[minmax(0,1fr)_380px]">
        <div className="flex min-w-0 flex-col gap-5">
          {t && (t.summary || t.verdict || t.assessment) && (
            <Panel title="Triage assessment" description={t.ai_used ? "From AI triage · advisory, the analyst decides" : "Rule-based triage"}
              actions={<Badge variant={t.ai_used ? "ai" : "outline"}>{t.ai_used ? "AI triage" : "Rule-based"}</Badge>}>
              <div className="flex items-start gap-4">
                <span className={cn("flex size-10 shrink-0 items-center justify-center rounded-lg border bg-background", assess?.tone ?? "text-muted-foreground")}><Brain className="size-5" /></span>
                <div className="min-w-0">
                  <p className={cn("text-lg font-semibold", assess?.tone)}>{assess?.label ?? t.verdict?.replace(/_/g, " ") ?? "No assessment"}</p>
                  <p className="text-xs text-muted-foreground">{[t.verdict && `verdict ${t.verdict.replace(/_/g, " ")}`, t.confidence && `${t.confidence} confidence`].filter(Boolean).join(" · ")}</p>
                  {t.summary && <p className="mt-2 text-sm leading-relaxed">{t.summary}</p>}
                </div>
              </div>
            </Panel>
          )}
          <Panel title="Source facts" description="Values exactly as received from the SIEM; nothing here is AI-generated">
            <dl className="grid gap-x-8 text-[13px] md:grid-cols-2">
              <Fact k="Event time">{formatDateTime(a.event_time)}</Fact>
              <Fact k="Original timestamp"><span className="font-mono text-xs">{a.event_time_raw ?? "missing in source"}</span></Fact>
              <Fact k="Ingested">{formatDateTime(a.ingested_at)}</Fact>
              <Fact k="Source">{a.source_vendor} / {a.source_product}{a.connector_name && <> · {a.connector_name}</>}</Fact>
              <Fact k="Source alert ID"><span className="font-mono text-xs">{a.source_alert_id ?? "—"}</span></Fact>
              <Fact k="Rule"><span className="font-mono">{a.rule_id ?? "—"}</span> · level {a.source_level ?? "?"}</Fact>
              <Fact k="Rule groups"><span className="flex flex-wrap gap-1">{a.rule_groups.length ? a.rule_groups.map((g) => <Badge key={g} variant="secondary" className="font-mono">{g}</Badge>) : "—"}</span></Fact>
              <Fact k="Category">{a.category}</Fact>
              <Fact k="Asset">{a.asset ? <AssetContext name={a.asset} /> : <span className="font-mono">—</span>}</Fact>
              {a.prescore != null && <Fact k="Pre-score"><span className="font-medium tabular">{a.prescore}</span>/100 <span className="text-xs text-muted-foreground">({(a.prescore_reasons ?? []).join("; ")})</span></Fact>}
              <Fact k="MITRE ATT&CK" wide>
                <span className="flex flex-wrap items-center gap-1">{a.mitre_techniques.length ? a.mitre_techniques.map((x) => <Badge key={x} variant="outline" className="font-mono">{x}</Badge>) : "none tagged by source rule"}
                  {a.mitre_tactics.length > 0 && <span className="text-xs text-muted-foreground">({a.mitre_tactics.join(", ")})</span>}</span>
              </Fact>
            </dl>
          </Panel>
          <Panel title={`Raw source document${a.raw_truncated ? " (truncated)" : ""}`} description="Stored as evidence (max 64 KB)" actions={<CopyButton text={JSON.stringify(a.raw, null, 2)} />}>
            <pre className="max-h-[480px] overflow-auto rounded-lg border bg-muted/40 p-4 font-mono text-[11.5px] leading-relaxed">{JSON.stringify(a.raw, null, 2)}</pre>
          </Panel>
        </div>
        <aside className="flex flex-col gap-5">
          <Panel title="Status" description={a.status_updated_at ? `Updated ${formatRelative(a.status_updated_at)}` : undefined}>
            {a.status_reason && <p className="mb-3 rounded-md bg-muted/50 px-2.5 py-1.5 text-xs text-muted-foreground">{a.status_reason}</p>}
            <StatusControl ids={[a.id]} current={a.status as AlertStatus} />
          </Panel>
          <Panel title="Orchestration">
            {a.orchestration_run_id ? (
              <div className="flex flex-wrap items-center gap-2 text-xs">
                {a.orchestration_status && <RunStatusBadge status={a.orchestration_status as RunStatus} />}
                {can("ai.read") && <Button variant="outline" size="sm" asChild className="ml-auto"><Link href={`/ai/executions/${a.orchestration_run_id}`}>Open run <ArrowUpRight className="size-3.5" /></Link></Button>}
              </div>
            ) : <p className="text-xs text-muted-foreground">{a.orchestration_note ?? "Not sent to the orchestrator: severity below the connector's threshold."}</p>}
          </Panel>
          <Panel title="Entities" description="Extracted from structured source fields">
            {a.entities.length === 0 ? <p className="text-xs text-muted-foreground">None</p> : (
              <div className="flex flex-col gap-3">
                {types.map((x) => (
                  <div key={x}>
                    <p className="mb-1 text-xs font-medium text-muted-foreground">{x} · {a.entities.filter((e) => e.type === x).length}</p>
                    <div className="flex flex-wrap gap-1">{a.entities.filter((e) => e.type === x).map((e) => <Badge key={e.value} variant="outline" className="font-mono break-all">{e.value}</Badge>)}</div>
                  </div>
                ))}
              </div>
            )}
          </Panel>
          <Panel title="Derived signals" description="Deterministic, from structured fields; input to orchestrator routing">
            {a.signals.length === 0 ? <p className="text-xs text-muted-foreground">None</p> : <div className="flex flex-wrap gap-1">{a.signals.map((x) => <Badge key={x} variant="outline" className="font-mono">{x}</Badge>)}</div>}
          </Panel>
        </aside>
      </div>
    </div>
  )
}

function Signal({ label, value, sub, children }: { label: string; value: ReactNode; sub?: string; children?: ReactNode }) {
  return (
    <div className="flex min-w-0 flex-col gap-2 px-5 py-4">
      <p className="text-xs font-medium text-muted-foreground">{label}</p>
      <p className="truncate text-2xl leading-none font-semibold tabular">{value}</p>
      {children}
      {sub && <p className="truncate text-[11px] text-muted-foreground" title={sub}>{sub}</p>}
    </div>
  )
}

function Fact({ k, children, wide }: { k: string; children: ReactNode; wide?: boolean }) {
  return (
    <div className={cn("flex gap-3 border-b border-dashed py-2", wide && "md:col-span-2")}>
      <dt className="w-36 shrink-0 text-muted-foreground">{k}</dt>
      <dd className="min-w-0 break-words">{children}</dd>
    </div>
  )
}

function CopyButton({ text }: { text: string }) {
  const [done, setDone] = useState(false)
  return (
    <Button variant="ghost" size="sm" onClick={() => { void navigator.clipboard.writeText(text).then(() => { setDone(true); setTimeout(() => setDone(false), 1500) }) }}>
      {done ? <Check className="size-3.5" /> : <Copy className="size-3.5" />} {done ? "Copied" : "Copy"}
    </Button>
  )
}
