"use client"

import { useQuery } from "@tanstack/react-query"
import Link from "next/link"
import { ArrowRight, Download, ExternalLink, History } from "lucide-react"
import { useMemo, useState } from "react"

import { AlertStatusBadge, SeverityBadge } from "@/components/soc-operations/alerts/severity-badge"
import { GraphCanvas, GraphLegend } from "@/components/soc-operations/correlation/graph-canvas"
import { SeedBar, useSeed } from "@/components/soc-operations/correlation/seed-bar"
import { VirusTotalReports } from "@/components/threat-intel/virustotal-reports"
import { PageHeader } from "@/components/layout/page-header"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Panel } from "@/components/ui/panel"
import { EmptyState, ErrorState, LoadingState } from "@/components/ui/states"
import { api, apiUrl } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import { hasSeed, seedQuery, type GraphData } from "@/lib/correlation"
import { formatDateTime, formatRelative } from "@/lib/format"
import { groupByRule, type GroupNode } from "@/lib/graph-transform"
import type { VirusTotalReport } from "@/lib/intel"
import { cn } from "@/lib/utils"

interface EntityProfile {
  id: string; type: string; value: string; alert_count: number; first_seen: string; last_seen: string
  by_severity: Record<string, number>; unresolved_alerts: number
  top_rules: { rule_id: string | null; title: string; alerts: number }[]
  co_occurring: { id: string; type: string; value: string; shared_alerts: number }[]
  threat_intel: { indicator: { id: string; threat: string | null; confidence: number | null }; source: { name: string } }[] | null
  ip_reputation: { source: string; score: number | null; total_reports: number | null; country: string | null; checked_at: string }[] | null
  virustotal: VirusTotalReport[] | null
}

export function AttackGraphView() {
  const { can } = useAuth()
  const { seed, hours, set } = useSeed()
  const [hops, setHops] = useState(1)
  const [labels, setLabels] = useState(true)
  const [selected, setSelected] = useState<GroupNode | null>(null)
  const [grouping, setGrouping] = useState<boolean | null>(null) // null = automatic
  const [kinds, setKinds] = useState<Record<string, boolean | null>>({ observed: true, correlated: true, temporal: null })
  const q = useQuery({
    queryKey: ["correlation", "graph", seed, hours, hops],
    queryFn: () => api<GraphData>("/correlation/graph", { query: { ...seedQuery(seed, hours), hops } }),
    enabled: hasSeed(seed),
  })
  const tl = new URLSearchParams(seedQuery(seed, hours))
  const big = (q.data?.counts.alerts ?? 0) > 30
  const grouped = grouping ?? big
  const show = (k: string) => kinds[k] ?? !big
  const view = useMemo(() => {
    if (!q.data) return null
    const base = grouped ? groupByRule(q.data) : q.data
    return { ...base, edges: base.edges.filter((e) => kinds[e.kind] ?? !big) }
  }, [q.data, grouped, kinds, big])

  return (
    <>
      <PageHeader
        title="Attack Graph"
        description="Entities and alerts linked by evidence from ingested alerts. Every link states how it is known: observed in an alert, correlated through shared alerts, or a temporal sequence. No link is inferred by AI."
        actions={hasSeed(seed) && (
          <>
            <Button variant="outline" asChild><Link href={`/timeline?${new URLSearchParams({ ...(seed.investigation ? { investigation: seed.investigation } : seed.alert ? { alert: seed.alert } : { entity: seed.entity ?? "" }), hours: String(hours) })}`}><History className="size-4" /> Timeline</Link></Button>
            {can("attack_graph.export") && <Button variant="outline" asChild><a href={apiUrl("/correlation/export", { ...Object.fromEntries(tl), what: "graph", hops: String(hops) })}><Download className="size-4" /> Export JSON</a></Button>}
          </>
        )}
      />
      <SeedBar label={q.data?.seed.label ?? null} seed={seed} hours={hours} onChange={(s, h) => { setSelected(null); set(s, h) }} />
      {!hasSeed(seed) ? (
        <div className="rounded-lg border bg-card"><EmptyState title="Choose a starting point">Search an entity above, or open the graph from an alert or an investigation.</EmptyState></div>
      ) : q.isPending ? <LoadingState /> : q.isError ? <ErrorState error={q.error} onRetry={() => void q.refetch()} /> : (
        <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_340px]">
          <div className="flex min-w-0 flex-col gap-3">
            <div className="flex flex-wrap items-center gap-3 text-xs">
              <span className="text-muted-foreground">{q.data.counts.alerts} alert{q.data.counts.alerts === 1 ? "" : "s"} · {q.data.counts.entities} entit{q.data.counts.entities === 1 ? "y" : "ies"} · {q.data.counts.edges} links</span>
              {q.data.truncated && <Badge variant="warning">Showing the 150 most recent related alerts</Badge>}
              <div className="ml-auto flex gap-1" role="group" aria-label="Depth">
                {[1, 2].map((h) => <button key={h} type="button" aria-pressed={hops === h} onClick={() => setHops(h)} className={cn("rounded-md px-2 py-1", hops === h ? "bg-primary text-primary-foreground" : "text-muted-foreground hover:bg-muted")}>{h === 1 ? "Shared entities" : "All entities of related alerts"}</button>)}
              </div>
              <label className="flex items-center gap-1 text-muted-foreground"><input type="checkbox" checked={labels} onChange={(e) => setLabels(e.target.checked)} /> Labels</label>
            </div>
            <div className="flex flex-wrap items-center gap-3 text-xs text-muted-foreground">
              <label className="flex items-center gap-1"><input type="checkbox" checked={grouped} onChange={(e) => { setSelected(null); setGrouping(e.target.checked) }} /> Group alerts by rule</label>
              <span className="text-subtle">Show:</span>
              {(["observed", "correlated", "temporal"] as const).map((k) => (
                <label key={k} className="flex items-center gap-1 capitalize"><input type="checkbox" checked={show(k)} onChange={(e) => setKinds((s) => ({ ...s, [k]: e.target.checked }))} /> {k}</label>
              ))}
              {big && <span className="text-subtle">Large graph: alerts grouped and temporal links hidden by default.</span>}
            </div>
            {q.data.nodes.length === 0 ? <div className="rounded-lg border bg-card"><EmptyState title="Nothing to draw">No alerts or entities in this window.</EmptyState></div> : (
              <GraphCanvas data={view!} selected={selected?.id ?? null} onSelect={setSelected} showLabels={labels && view!.nodes.length <= 80} />
            )}
            <GraphLegend />
            {q.data.tactic_sequence.steps.length > 0 && (
              <Panel title="Tactic sequence" description={q.data.tactic_sequence.note}>
                <ol className="flex flex-wrap items-center gap-1.5 text-xs" data-testid="tactic-sequence">
                  {q.data.tactic_sequence.steps.map((s, i) => (
                    <li key={s.tactic} className="flex items-center gap-1.5">
                      {i > 0 && <ArrowRight className="size-3 text-subtle" />}
                      <Badge variant="outline" className="capitalize" title={`first seen ${formatDateTime(s.first_seen)} · ${s.alert_ids.length} alert(s)`}>{s.tactic}</Badge>
                    </li>
                  ))}
                </ol>
                {q.data.tactic_sequence.steps.length >= 2 && (
                  <p className="mt-2 text-[11px] text-subtle">{q.data.tactic_sequence.follows_kill_chain_order ? "First appearances follow the ATT&CK kill-chain order: worth investigating." : "First appearances do not follow the kill-chain order."}</p>
                )}
              </Panel>
            )}
          </div>
          <div className="xl:sticky xl:top-4 xl:self-start">
            {selected ? <NodePanel node={selected} hours={hours} onCenter={(id) => { setSelected(null); set({ entity: id }) }} /> : (
              <div className="rounded-lg border border-dashed bg-card px-5 py-8 text-center text-xs text-muted-foreground">Select a node to see its evidence. Drag to pan, scroll to zoom.</div>
            )}
          </div>
        </div>
      )}
    </>
  )
}

/** Long values (hashes) keep their recognisable ends: ae5ce162…a378d2. */
function middle(v: string) {
  return v.length > 30 ? `${v.slice(0, 12)}…${v.slice(-8)}` : v
}

function NodePanel({ node, hours, onCenter }: { node: GroupNode; hours: number; onCenter: (entityId: string) => void }) {
  const profile = useQuery({
    queryKey: ["correlation", "entity", node.ref],
    queryFn: () => api<EntityProfile>(`/correlation/entities/${node.ref}`),
    enabled: node.kind !== "alert",
  })
  if (node.kind === "alert" && node.members && node.members.length > 1) {
    const members = [...node.members].sort((a, b) => (b.time ?? "").localeCompare(a.time ?? ""))
    return (
      <Panel title={`Alert group · ${node.members.length} alerts`}>
        <p className="text-sm font-medium">{node.label}</p>
        <p className="mt-1 text-xs text-muted-foreground">Same detection rule{node.rule_id && <> <span className="font-mono">{node.rule_id}</span></>} · highest severity <SeverityBadge severity={node.severity ?? "informational"} /></p>
        <ul className="mt-2 max-h-72 space-y-1 overflow-y-auto text-xs">
          {members.slice(0, 50).map((m) => (
            <li key={m.id} className="flex items-center gap-1.5">
              {m.status && <AlertStatusBadge status={m.status} />}
              <Link href={`/alerts/${m.id}`} className="text-primary hover:underline">{m.time ? formatDateTime(m.time) : m.id}</Link>
            </li>
          ))}
        </ul>
        {members.length > 50 && <p className="mt-1 text-[11px] text-subtle">Showing 50 of {members.length}.</p>}
      </Panel>
    )
  }
  if (node.kind === "alert") {
    return (
      <Panel title="Alert">
        <p className="flex flex-wrap gap-1"><SeverityBadge severity={node.severity ?? "informational"} />{node.status && <AlertStatusBadge status={node.status} />}</p>
        <p className="mt-2 text-sm font-medium">{node.label}</p>
        <p className="mt-1 text-xs text-muted-foreground">{node.time && formatDateTime(node.time)}{node.rule_id && <> · rule <span className="font-mono">{node.rule_id}</span></>}</p>
        {node.mitre_techniques && node.mitre_techniques.length > 0 && <p className="mt-2 flex flex-wrap gap-1">{node.mitre_techniques.map((t) => <Badge key={t} variant="outline" className="font-mono">{t}</Badge>)}</p>}
        <Button size="sm" variant="outline" className="mt-3" asChild><Link href={`/alerts/${node.ref}`}>Open alert <ExternalLink className="size-3.5" /></Link></Button>
      </Panel>
    )
  }
  const p = profile.data
  return (
    <Panel title={`Entity · ${node.kind}`}>
      <p className="font-mono text-sm break-all">{node.label}</p>
      {profile.isPending ? <LoadingState /> : profile.isError ? <ErrorState error={profile.error} /> : p && (
        <div className="mt-2 space-y-3 text-xs">
          <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1">
            <dt className="text-subtle">Alerts</dt><dd>{p.alert_count} total · {p.unresolved_alerts} unresolved</dd>
            <dt className="text-subtle">First seen</dt><dd>{formatDateTime(p.first_seen)}</dd>
            <dt className="text-subtle">Last seen</dt><dd>{formatRelative(p.last_seen)}</dd>
          </dl>
          {p.threat_intel && p.threat_intel.length > 0 && (
            <div className="rounded-sm border border-sev-critical/30 bg-sev-critical/5 px-2 py-1.5"><p className="mb-0.5 font-medium text-sev-critical">Threat intelligence match</p>
              <ul>{p.threat_intel.map((m) => <li key={m.indicator.id}>{m.source.name}{m.indicator.threat && <> · {m.indicator.threat}</>}</li>)}</ul></div>
          )}
          {p.ip_reputation?.map((r) => (
            <p key={r.source}><span className="text-subtle">{r.source}: </span><span className={(r.score ?? 0) >= 75 ? "font-semibold text-sev-critical" : ""}>{r.score ?? "?"}% abuse confidence</span> · {r.total_reports ?? 0} reports{r.country && <> · {r.country}</>}</p>
          ))}
          {p.virustotal && p.virustotal.length > 0 && (
            <div><p className="mb-1 text-subtle">VirusTotal</p><VirusTotalReports reports={p.virustotal} showValue={false} /></div>
          )}
          {p.top_rules.length > 0 && (
            <div><p className="mb-1 text-subtle">Top rules</p>
              <ul className="space-y-0.5">{p.top_rules.slice(0, 5).map((r) => <li key={r.rule_id ?? r.title} className="line-clamp-1"><span className="font-mono text-subtle">{r.rule_id ?? "—"}</span> {r.title} <span className="text-subtle">×{r.alerts}</span></li>)}</ul></div>
          )}
          {p.co_occurring.length > 0 && (
            <div><p className="mb-1 text-subtle">Often seen with</p>
              <ul className="divide-y rounded-md border">{p.co_occurring.slice(0, 10).map((c) => (
                <li key={c.id}><button type="button" onClick={() => onCenter(c.id)} title={`${c.type}: ${c.value} (center graph here)`}
                  className="flex w-full min-w-0 items-center gap-2 px-2 py-1 text-left hover:bg-muted">
                  <span className="w-14 shrink-0 text-[10px] text-subtle">{c.type.replace("_", " ")}</span>
                  <span className="min-w-0 flex-1 truncate font-mono">{middle(c.value)}</span>
                  <span className="shrink-0 text-subtle tabular">×{c.shared_alerts}</span>
                </button></li>
              ))}</ul></div>
          )}
          <div className="flex flex-wrap gap-2">
            <Button size="sm" variant="outline" onClick={() => onCenter(node.ref)}>Center graph here</Button>
            <Button size="sm" variant="ghost" asChild><Link href={`/timeline?entity=${node.ref}&hours=${hours}`}>Timeline</Link></Button>
          </div>
        </div>
      )}
    </Panel>
  )
}
