"use client"

import { keepPreviousData, useQuery } from "@tanstack/react-query"
import Link from "next/link"
import { Plus, Search } from "lucide-react"
import { useState } from "react"

import { SeverityBadge } from "@/components/soc-operations/alerts/severity-badge"
import { Pagination } from "@/components/common/pagination"
import { CreateIncidentDialog, IncidentStatusBadge, PriorityBadge } from "@/components/soc-operations/incidents/incident-ui"
import { PageHeader } from "@/components/layout/page-header"
import { SlaCell } from "@/components/soc-operations/sla/sla-ui"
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
import { CATEGORIES, INCIDENT_STATUSES, STATUS_LABEL, type Incident } from "@/lib/incidents"
import type { Page } from "@/lib/types"
import { cn } from "@/lib/utils"

const PAGE_SIZE = 25
const FILTERS = [{ value: "open", label: "Open" }, { value: null, label: "All" },
  ...INCIDENT_STATUSES.map((s) => ({ value: s as string | null, label: STATUS_LABEL[s] }))]

interface IncidentStats {
  open: number
  by_status: Record<string, number>
  open_by_priority: Record<string, number>
  sla?: {
    enabled: boolean
    open_breached: number
    open_at_risk: number
    compliance: { percent: number | null; measured: number }
  }
}

export function IncidentsView() {
  const { can } = useAuth()
  const [filter, setFilter] = useState<string | null>("open")
  const [mine, setMine] = useState(false)
  const [slaFilter, setSlaFilter] = useState<"breached" | "at_risk" | null>(null)
  const [q, setQ] = useState("")
  const [page, setPage] = useState(1)
  const [creating, setCreating] = useState(false)
  const search = useDebounced(q)
  const stats = useQuery({
    queryKey: ["incidents", "stats"],
    queryFn: () => api<IncidentStats>("/incidents/stats"),
    refetchInterval: 30_000,
  })
  const list = useQuery({
    queryKey: ["incidents", { filter, mine, search, page, slaFilter }],
    queryFn: () => {
      const qs = new URLSearchParams({ page: String(page), page_size: String(PAGE_SIZE) })
      if (filter) qs.append("status", filter)
      if (mine) qs.set("mine", "true")
      if (search) qs.set("q", search)
      if (slaFilter) qs.set("sla", slaFilter)
      return api<Page<Incident>>(`/incidents?${qs.toString()}`)
    },
    placeholderData: keepPreviousData,
    refetchInterval: 20_000,
  })
  const s = stats.data
  const slaOn = Boolean(s?.sla?.enabled)
  const reset = (f: () => void) => { f(); setPage(1) }
  return (
    <>
      <PageHeader
        title="Incidents"
        description="Confirmed or suspected security incidents from detection to closure: priority, escalation, response tasks and measured response times. Times are counted from the earliest linked evidence."
        actions={can("incidents.create") && <Button onClick={() => setCreating(true)}><Plus className="size-4" /> Raise incident</Button>}
      />
      <div className={cn("mb-4 grid grid-cols-2 gap-3", slaOn ? "lg:grid-cols-6" : "lg:grid-cols-4")}>
        <StatTile label="Open" value={s?.open ?? null} tone="warning" />
        <StatTile label="P1 open" value={s?.open_by_priority.P1 ?? null} tone="critical" />
        <StatTile label="P2 open" value={s?.open_by_priority.P2 ?? null} tone="high" />
        <StatTile label="Closed" value={s?.by_status.closed ?? (s ? 0 : null)} tone="success" />
        {slaOn && s?.sla && (
          <>
            <StatTile label="SLA breached (open)" value={s.sla.open_breached} tone={s.sla.open_breached ? "critical" : "default"} />
            <StatTile label="SLA met, 30 days" value={s.sla.compliance.percent} unit="%"
              hint={s.sla.compliance.measured ? `${s.sla.compliance.measured} targets measured` : "no target decided yet"} />
          </>
        )}
      </div>
      <div className="rounded-lg border bg-card">
        <div className="flex flex-col gap-2 border-b p-2 lg:flex-row lg:items-center">
          <div className="flex flex-wrap gap-1" role="group" aria-label="Status filter">
            {FILTERS.map((f) => (
              <button key={f.label} type="button" aria-pressed={filter === f.value} onClick={() => reset(() => setFilter(f.value))}
                className={cn("rounded-md px-2.5 py-1 text-xs", filter === f.value ? "bg-primary text-primary-foreground" : "text-muted-foreground hover:bg-muted")}>{f.label}</button>
            ))}
          </div>
          {slaOn && (
            <div className="flex gap-1" role="group" aria-label="SLA filter">
              {([["breached", "SLA breached"], ["at_risk", "SLA at risk"]] as const).map(([v, label]) => (
                <button key={v} type="button" aria-pressed={slaFilter === v} onClick={() => reset(() => setSlaFilter(slaFilter === v ? null : v))}
                  className={cn("rounded-md border px-2.5 py-1 text-xs", slaFilter === v ? "border-primary bg-primary/10" : "text-muted-foreground")}>{label}</button>
              ))}
            </div>
          )}
          <button type="button" aria-pressed={mine} onClick={() => reset(() => setMine((m) => !m))}
            className={cn("rounded-md border px-2.5 py-1 text-xs", mine ? "border-primary bg-primary/10" : "text-muted-foreground")}>Assigned to me</button>
          <div className="relative lg:ml-auto lg:w-64">
            <Search className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-subtle" aria-hidden />
            <Input aria-label="Search incidents" placeholder="Search title or INC-number" className="h-8 pl-8 text-xs" value={q} onChange={(e) => reset(() => setQ(e.target.value))} />
          </div>
        </div>
        {list.isPending ? <LoadingState /> : list.isError ? <ErrorState error={list.error} onRetry={() => void list.refetch()} /> :
          list.data.items.length === 0 ? <EmptyState title="No incidents match these filters">Raise one from a concluded investigation, or with “Raise incident”.</EmptyState> : (
            <>
              <div className="overflow-x-auto">
                <Table>
                  <TableHeader><TableRow>
                    <TableHead className="w-24">Ref</TableHead><TableHead>Title</TableHead><TableHead>Priority</TableHead><TableHead>Severity</TableHead>
                    <TableHead>Status</TableHead>{slaOn && <TableHead>SLA</TableHead>}<TableHead>Escalation</TableHead><TableHead>Assignee</TableHead><TableHead>Detected</TableHead>
                  </TableRow></TableHeader>
                  <TableBody>
                    {list.data.items.map((i) => (
                      <TableRow key={i.id}>
                        <TableCell className="font-mono text-xs">{i.ref}</TableCell>
                        <TableCell className="max-w-md">
                          <Link href={`/incidents/${i.id}`} className="line-clamp-1 font-medium hover:underline">{i.title}</Link>
                          <span className="text-[11px] text-subtle">{CATEGORIES[i.category]}{i.open_tasks ? ` · ${i.open_tasks} open task(s)` : ""}</span>
                        </TableCell>
                        <TableCell><PriorityBadge priority={i.priority} /></TableCell>
                        <TableCell><SeverityBadge severity={i.severity} /></TableCell>
                        <TableCell><IncidentStatusBadge status={i.status} /></TableCell>
                        {slaOn && <TableCell><SlaCell sla={i.sla} /></TableCell>}
                        <TableCell>{i.escalation_level > 0 ? <Badge variant="high">{i.escalation_label}</Badge> : <span className="text-xs text-subtle">L1</span>}</TableCell>
                        <TableCell className="text-xs">{i.assignee?.name ?? <span className="text-subtle">unassigned</span>}</TableCell>
                        <TableCell className="text-xs whitespace-nowrap" title={formatDateTime(i.detected_at)}>{formatRelative(i.detected_at)}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
              <Pagination page={page} pageSize={PAGE_SIZE} total={list.data.total} onPage={setPage} />
            </>
          )}
      </div>
      {creating && <CreateIncidentDialog onClose={() => setCreating(false)} />}
    </>
  )
}
