"use client"

import { useQuery } from "@tanstack/react-query"
import Link from "next/link"
import { Download, GitBranch, UserRound } from "lucide-react"
import { useState } from "react"

import { AlertStatusBadge, SeverityBadge } from "@/components/soc-operations/alerts/severity-badge"
import { SeedBar, useSeed } from "@/components/soc-operations/correlation/seed-bar"
import { PageHeader } from "@/components/layout/page-header"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { EmptyState, ErrorState, LoadingState } from "@/components/ui/states"
import { api, apiUrl } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import { hasSeed, seedQuery, type TimelineData, type TimelineItem } from "@/lib/correlation"
import { cn } from "@/lib/utils"

const ACTION: Record<string, string> = {
  created: "Investigation created", note: "Analyst note", status_change: "Status changed", assignment: "Assignee changed",
  alert_added: "Alerts linked", alert_removed: "Alert removed", ai_analysis: "AI analysis completed", conclusion: "Concluded",
}
const SEVERITIES = ["critical", "high", "medium", "low", "informational"]

function utc(iso: string) {
  return new Date(iso).toISOString().replace("T", " ").slice(0, 19) + " UTC"
}

export function TimelineView() {
  const { can } = useAuth()
  const { seed, hours, set } = useSeed()
  const [analyst, setAnalyst] = useState(true)
  const [minSev, setMinSev] = useState("informational")
  const q = useQuery({
    queryKey: ["correlation", "timeline", seed, hours, analyst],
    queryFn: () => api<TimelineData>("/correlation/timeline", { query: { ...seedQuery(seed, hours), include_analyst: String(analyst) } }),
    enabled: hasSeed(seed),
  })
  const items = (q.data?.items ?? []).filter((i) => i.kind !== "alert" || SEVERITIES.indexOf(i.severity) <= SEVERITIES.indexOf(minSev))
  const days = new Map<string, TimelineItem[]>()
  for (const i of items) {
    const d = i.time.slice(0, 10)
    days.set(d, [...(days.get(d) ?? []), i])
  }
  const exportQ = seedQuery(seed, hours)
  const graphHref = `/attack-graph?${new URLSearchParams({ ...(seed.investigation ? { investigation: seed.investigation } : seed.alert ? { alert: seed.alert } : { entity: seed.entity ?? "" }), hours: String(hours) })}`

  return (
    <>
      <PageHeader
        title="Event Timeline"
        description="Chronological reconstruction from ingested alerts. Times are shown in UTC next to the original source timestamp and its timezone; every entry keeps its source reference."
        actions={hasSeed(seed) && (
          <>
            <Button variant="outline" asChild><Link href={graphHref}><GitBranch className="size-4" /> Attack graph</Link></Button>
            {can("timeline.export") && (
              <>
                <Button variant="outline" asChild><a href={apiUrl("/correlation/export", { ...exportQ, format: "csv" })}><Download className="size-4" /> CSV</a></Button>
                <Button variant="outline" asChild><a href={apiUrl("/correlation/export", { ...exportQ, format: "json" })}><Download className="size-4" /> JSON</a></Button>
              </>
            )}
          </>
        )}
      />
      <SeedBar label={q.data?.seed.label ?? null} seed={seed} hours={hours} onChange={set} />
      {!hasSeed(seed) ? (
        <div className="rounded-lg border bg-card"><EmptyState title="Choose a starting point">Search an entity above, or open the timeline from an alert or an investigation.</EmptyState></div>
      ) : q.isPending ? <LoadingState /> : q.isError ? <ErrorState error={q.error} onRetry={() => void q.refetch()} /> : (
        <div className="rounded-lg border bg-card">
          <div className="flex flex-wrap items-center gap-3 border-b px-3 py-2 text-xs">
            <span className="text-muted-foreground">{q.data.items.filter((i) => i.kind === "alert").length} alerts{q.data.truncated && " (first 500)"}</span>
            <label className="flex items-center gap-1 text-muted-foreground">Min. severity
              <select aria-label="Minimum severity" className="rounded-sm border bg-background px-1 py-0.5" value={minSev} onChange={(e) => setMinSev(e.target.value)}>
                {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
              </select>
            </label>
            {seed.investigation && <label className="flex items-center gap-1 text-muted-foreground"><input type="checkbox" checked={analyst} onChange={(e) => setAnalyst(e.target.checked)} /> Analyst activity</label>}
          </div>
          {items.length === 0 ? <EmptyState title="No events in this window" /> : (
            <div className="px-3 py-3" data-testid="timeline">
              {[...days.entries()].map(([day, list]) => (
                <section key={day} className="mb-4 last:mb-0">
                  <h3 className="sticky top-0 z-10 mb-2 bg-card py-1 font-mono text-xs font-medium text-muted-foreground">{day}</h3>
                  <ol className="relative ml-2 space-y-2 border-l pl-4">
                    {list.map((i) => <Entry key={`${i.kind}:${i.id}`} item={i} />)}
                  </ol>
                </section>
              ))}
            </div>
          )}
        </div>
      )}
    </>
  )
}

function Entry({ item }: { item: TimelineItem }) {
  if (item.kind === "analyst") {
    return (
      <li className="relative text-xs">
        <span className="absolute top-1 -left-[21px] size-2.5 rounded-full border-2 border-primary bg-card" aria-hidden />
        <p className="flex items-center gap-1.5 text-subtle"><UserRound className="size-3" /><span className="font-mono">{utc(item.time)}</span> · {ACTION[item.action] ?? item.action}</p>
        {item.body && <p className="mt-0.5 line-clamp-3 whitespace-pre-wrap">{item.body}</p>}
      </li>
    )
  }
  return (
    <li className={cn("relative rounded-md border px-2.5 py-1.5 text-xs", item.seed && "border-primary/60 bg-primary/5")}>
      <span className={cn("absolute top-2.5 -left-[21px] size-2.5 rounded-full", {
        critical: "bg-sev-critical", high: "bg-sev-high", medium: "bg-sev-medium", low: "bg-sev-low",
      }[item.severity] ?? "bg-sev-info")} aria-hidden />
      <p className="flex flex-wrap items-center gap-1.5">
        <span className="font-mono text-muted-foreground" title="Normalised to UTC">{utc(item.time)}</span>
        {item.time_raw && <span className="font-mono text-subtle" title="Original source timestamp">source: {item.time_raw}{item.source_timezone ? ` (${item.source_timezone})` : ""}</span>}
        <SeverityBadge severity={item.severity} /><AlertStatusBadge status={item.status} />
        {item.seed && <Badge variant="secondary">selected</Badge>}
      </p>
      <Link href={`/alerts/${item.id}`} className="mt-0.5 block font-medium hover:underline">{item.title}</Link>
      <p className="mt-0.5 font-mono text-[11px] text-subtle">
        {item.source} · {item.source_ref}{item.rule_id ? ` · rule ${item.rule_id}` : ""}{item.asset ? ` · ${item.asset}` : ""}
      </p>
      {item.entities.length > 0 && (
        <p className="mt-1 flex flex-wrap gap-1">{item.entities.slice(0, 8).map((e) => <Badge key={`${e.type}:${e.value}`} variant="outline" className="font-mono"><span className="text-subtle">{e.type}</span>{e.value}</Badge>)}</p>
      )}
    </li>
  )
}
