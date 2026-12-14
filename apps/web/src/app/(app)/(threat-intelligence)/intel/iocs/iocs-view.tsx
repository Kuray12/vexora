"use client"

import { keepPreviousData, useQuery } from "@tanstack/react-query"
import Link from "next/link"
import { useSearchParams } from "next/navigation"
import { Search } from "lucide-react"
import { useState } from "react"

import { Pagination } from "@/components/common/pagination"
import { PageHeader } from "@/components/layout/page-header"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { StatTile } from "@/components/ui/stat-tile"
import { EmptyState, ErrorState, LoadingState } from "@/components/ui/states"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { api } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import { formatDateTime, formatRelative } from "@/lib/format"
import { useDebounced } from "@/lib/hooks"
import type { IndicatorItem, Sighting } from "@/lib/intel"
import type { Page } from "@/lib/types"
import { cn } from "@/lib/utils"

const TYPES = ["ip", "domain", "url", "file_hash", "email"] as const
const PAGE_SIZE = 50

interface Stats { by_type: Record<string, number>; total: number; sighted_entities: number; enabled_sources: number; by_source: { id: string; name: string; indicators: number }[] }

function IndicatorMeta({ i }: { i: IndicatorItem }) {
  return (
    <span className="flex flex-wrap items-center gap-1">
      {i.threat && <span className="text-xs">{i.threat}</span>}
      {i.confidence != null && <Badge variant="outline" title="Confidence as published by the source">conf {i.confidence}</Badge>}
      {i.tlp && <Badge variant="outline" className="uppercase">{i.tlp}</Badge>}
      {i.tags.slice(0, 4).map((t) => <Badge key={t} variant="secondary">{t}</Badge>)}
    </span>
  )
}

export function IocsView() {
  const { can } = useAuth()
  const params = useSearchParams()
  const [tab, setTab] = useState<"sightings" | "indicators">(params.get("source") ? "indicators" : "sightings")
  const [type, setType] = useState<string | null>(null)
  const [q, setQ] = useState("")
  const [source, setSource] = useState<string | null>(params.get("source"))
  const [page, setPage] = useState(1)
  const search = useDebounced(q)
  const stats = useQuery({ queryKey: ["ti", "stats"], queryFn: () => api<Stats>("/threat-intel/stats") })
  const sightings = useQuery({
    queryKey: ["ti", "sightings", page], enabled: tab === "sightings", placeholderData: keepPreviousData,
    queryFn: () => api<Page<Sighting>>("/threat-intel/sightings", { query: { page, page_size: PAGE_SIZE } }),
  })
  const indicators = useQuery({
    queryKey: ["ti", "indicators", { type, search, source, page }], enabled: tab === "indicators", placeholderData: keepPreviousData,
    queryFn: () => api<Page<IndicatorItem>>("/threat-intel/indicators", {
      query: { page, page_size: PAGE_SIZE, ...(type ? { type } : {}), ...(search ? { q: search } : {}), ...(source ? { source_id: source } : {}) },
    }),
  })
  const s = stats.data
  const reset = (f: () => void) => { f(); setPage(1) }

  return (
    <>
      <PageHeader title="IOC Intelligence"
        description="Indicators imported from your threat intelligence sources, and the ones that match entities seen in your alerts. A match is an exact value match, not proof of compromise; no match does not mean clean."
        actions={can("integrations.read") && <Button variant="outline" asChild><Link href="/integrations/threat-intel">Manage sources</Link></Button>} />
      <div className="mb-4 grid grid-cols-2 gap-3 lg:grid-cols-4">
        <StatTile label="Sighted entities" value={s?.sighted_entities ?? null} tone="critical" hint="entities matching an indicator" />
        <StatTile label="Active indicators" value={s?.total ?? null} />
        <StatTile label="Enabled sources" value={s?.enabled_sources ?? null} />
        <StatTile label="Hash indicators" value={s?.by_type.file_hash ?? null} hint={s ? `IP ${s.by_type.ip} · domain ${s.by_type.domain} · URL ${s.by_type.url}` : undefined} />
      </div>
      {s && s.enabled_sources === 0 && (
        <div className="mb-4 rounded-md border bg-muted/50 px-3 py-2 text-xs text-muted-foreground">
          No threat intelligence source is enabled, so nothing can match. {can("integrations.create") && <Link className="text-primary hover:underline" href="/integrations/threat-intel">Connect a source</Link>}
        </div>
      )}
      <div className="rounded-lg border bg-card">
        <div className="flex flex-col gap-2 border-b p-2 lg:flex-row lg:items-center">
          <div className="flex gap-1" role="tablist" aria-label="View">
            {(["sightings", "indicators"] as const).map((t) => (
              <button key={t} type="button" role="tab" aria-selected={tab === t} onClick={() => reset(() => setTab(t))}
                className={cn("rounded-md px-2.5 py-1 text-xs capitalize", tab === t ? "bg-primary text-primary-foreground" : "text-muted-foreground hover:bg-muted")}>{t}</button>
            ))}
          </div>
          {tab === "indicators" && (
            <>
              <div className="flex flex-wrap gap-1" role="group" aria-label="Type filter">
                {[null, ...TYPES].map((t) => (
                  <button key={t ?? "all"} type="button" aria-pressed={type === t} onClick={() => reset(() => setType(t))}
                    className={cn("rounded-md px-2 py-1 text-xs", type === t ? "bg-secondary text-foreground" : "text-muted-foreground hover:bg-muted")}>{t ?? "all types"}</button>
                ))}
              </div>
              {source && <Badge variant="outline" className="cursor-pointer" onClick={() => reset(() => setSource(null))}>source: {s?.by_source.find((x) => x.id === source)?.name ?? "selected"} ✕</Badge>}
              <div className="relative lg:ml-auto lg:w-64">
                <Search className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-subtle" aria-hidden />
                <Input aria-label="Search indicators" placeholder="Value or threat name" className="h-8 pl-8 text-xs" value={q} onChange={(e) => reset(() => setQ(e.target.value))} />
              </div>
            </>
          )}
        </div>
        {tab === "sightings" ? (
          sightings.isPending ? <LoadingState /> : sightings.isError ? <ErrorState error={sightings.error} /> :
            sightings.data.items.length === 0 ? <EmptyState title="No sightings">No imported indicator equals an entity from your alerts.</EmptyState> : (
              <>
                <div className="overflow-x-auto" data-testid="sightings">
                  <Table>
                    <TableHeader><TableRow><TableHead>Entity</TableHead><TableHead className="text-right">Alerts</TableHead><TableHead>Last seen</TableHead><TableHead>Indicator</TableHead><TableHead>Source</TableHead></TableRow></TableHeader>
                    <TableBody>
                      {sightings.data.items.map((x) => (
                        <TableRow key={`${x.entity.id}:${x.indicator.id}`}>
                          <TableCell><Link href={`/attack-graph?entity=${x.entity.id}&hours=72`} className="font-mono text-xs hover:underline"><span className="text-subtle">{x.entity.type} </span>{x.entity.value}</Link></TableCell>
                          <TableCell className="tabular text-right text-xs">{x.entity.alert_count}</TableCell>
                          <TableCell className="text-xs" title={formatDateTime(x.entity.last_seen)}>{formatRelative(x.entity.last_seen)}</TableCell>
                          <TableCell><IndicatorMeta i={x.indicator} /></TableCell>
                          <TableCell className="text-xs">{x.indicator.source}</TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </div>
                <Pagination page={page} pageSize={PAGE_SIZE} total={sightings.data.total} onPage={setPage} />
              </>
            )
        ) : (
          indicators.isPending ? <LoadingState /> : indicators.isError ? <ErrorState error={indicators.error} /> :
            indicators.data.items.length === 0 ? <EmptyState title="No indicators match these filters" /> : (
              <>
                <div className="overflow-x-auto" data-testid="indicators">
                  <Table>
                    <TableHeader><TableRow><TableHead>Type</TableHead><TableHead>Value</TableHead><TableHead>Context</TableHead><TableHead>Source</TableHead><TableHead>Last seen</TableHead><TableHead>Expires</TableHead></TableRow></TableHeader>
                    <TableBody>
                      {indicators.data.items.map((i) => (
                        <TableRow key={i.id}>
                          <TableCell><Badge variant="outline" className="font-mono">{i.type}</Badge></TableCell>
                          <TableCell className="max-w-sm"><span className="line-clamp-1 font-mono text-xs break-all" title={i.value}>{i.value}</span></TableCell>
                          <TableCell><IndicatorMeta i={i} /></TableCell>
                          <TableCell className="text-xs">{i.source}</TableCell>
                          <TableCell className="text-xs whitespace-nowrap">{i.last_seen ? formatRelative(i.last_seen) : "—"}</TableCell>
                          <TableCell className="text-xs whitespace-nowrap">{i.expires_at ? formatDateTime(i.expires_at) : "—"}</TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </div>
                <Pagination page={page} pageSize={PAGE_SIZE} total={indicators.data.total} onPage={setPage} />
              </>
            )
        )}
      </div>
    </>
  )
}
