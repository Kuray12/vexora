"use client"

import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import Link from "next/link"
import { Loader2, Plus, Radar, Search, Upload } from "lucide-react"
import { useState } from "react"
import { toast } from "sonner"

import { Pagination } from "@/components/common/pagination"
import { PageHeader } from "@/components/layout/page-header"
import { AssetDialog, CriticalityLabel, ImportDialog } from "@/components/soc-operations/assets/asset-ui"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { StatTile } from "@/components/ui/stat-tile"
import { EmptyState, ErrorState, LoadingState } from "@/components/ui/states"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { api } from "@/lib/api"
import { CRITICALITIES, ENVIRONMENTS, sourceLabel, type Asset, type AssetStats } from "@/lib/assets"
import { useAuth } from "@/lib/auth"
import { formatDateTime, formatRelative } from "@/lib/format"
import { toastError, useDebounced } from "@/lib/hooks"
import type { Page } from "@/lib/types"
import { cn } from "@/lib/utils"

const PAGE_SIZE = 25
const CRIT_FILTERS: { value: string | null; label: string }[] = [
  { value: null, label: "All" },
  ...CRITICALITIES.map((c) => ({ value: c as string, label: c[0].toUpperCase() + c.slice(1) })),
  { value: "unrated", label: "Not rated" },
]

export function AssetsView() {
  const { can } = useAuth()
  const manage = can("assets.manage")
  const qc = useQueryClient()
  const [crit, setCrit] = useState<string | null>(null)
  const [env, setEnv] = useState("")
  const [source, setSource] = useState("")
  const [q, setQ] = useState("")
  const [page, setPage] = useState(1)
  const [dialog, setDialog] = useState<"add" | "import" | null>(null)
  const search = useDebounced(q)
  const stats = useQuery({ queryKey: ["assets", "stats"], queryFn: () => api<AssetStats>("/assets/stats") })
  const list = useQuery({
    queryKey: ["assets", { crit, env, source, search, page }],
    queryFn: () => {
      const qs = new URLSearchParams({ page: String(page), page_size: String(PAGE_SIZE) })
      if (crit === "unrated") qs.set("unrated", "true")
      else if (crit) qs.append("criticality", crit)
      if (env) qs.append("environment", env)
      if (source) qs.set("source", source)
      if (search) qs.set("q", search)
      return api<Page<Asset>>(`/assets?${qs.toString()}`)
    },
    placeholderData: keepPreviousData,
  })
  const discover = useMutation({
    mutationFn: () => api<{ alerts: number; velociraptor?: Record<string, number> }>("/assets/discover", { method: "POST" }),
    onSuccess: (r) => {
      void qc.invalidateQueries({ queryKey: ["assets"] })
      const velo = Object.entries(r.velociraptor ?? {}).map(([k, n]) => `${n} from Velociraptor (${k})`)
      toast.success(`Discovery done: ${r.alerts} host(s) from alerts${velo.length ? `, ${velo.join(", ")}` : ""}`)
    },
    onError: (e) => toastError(e),
  })
  const reset = (f: () => void) => { f(); setPage(1) }
  const s = stats.data
  return (
    <>
      <PageHeader
        title="Assets"
        description="The hosts the SOC protects, with their business context. Discovered from alerts every 5 minutes and from Velociraptor clients every 6 hours; criticality, owner and environment are set here or by CSV import, and are never overwritten by discovery."
        actions={manage && <>
          <Button variant="outline" onClick={() => discover.mutate()} disabled={discover.isPending}>
            {discover.isPending ? <Loader2 className="size-4 animate-spin" /> : <Radar className="size-4" />} Run discovery
          </Button>
          <Button variant="outline" onClick={() => setDialog("import")}><Upload className="size-4" /> Import CSV</Button>
          <Button onClick={() => setDialog("add")}><Plus className="size-4" /> Add asset</Button>
        </>}
      />
      <div className="mb-4 grid grid-cols-2 gap-3 lg:grid-cols-5" data-testid="asset-stats">
        <StatTile label="Assets" value={s?.total ?? null} />
        <StatTile label="Critical" value={s?.by_criticality.critical ?? null} tone="critical" />
        <StatTile label="High" value={s?.by_criticality.high ?? null} tone="high" />
        <StatTile label="Not rated" value={s?.unrated ?? null} hint="Rate them so scoring can use business impact" />
        <StatTile label="Not seen in 7 days" value={s?.not_seen_7d ?? null} hint="Decommissioned, or no longer reporting" />
      </div>
      <div className="rounded-lg border bg-card">
        <div className="flex flex-col gap-2 border-b p-2 lg:flex-row lg:items-center">
          <div className="flex flex-wrap gap-1" role="group" aria-label="Criticality filter">
            {CRIT_FILTERS.map((f) => (
              <button key={f.label} type="button" aria-pressed={crit === f.value} onClick={() => reset(() => setCrit(f.value))}
                className={cn("rounded-md px-2.5 py-1 text-xs", crit === f.value ? "bg-primary text-primary-foreground" : "text-muted-foreground hover:bg-muted")}>{f.label}</button>
            ))}
          </div>
          <select aria-label="Environment" className="h-8 rounded-md border bg-background px-2 text-xs" value={env} onChange={(e) => reset(() => setEnv(e.target.value))}>
            <option value="">Any environment</option>
            {ENVIRONMENTS.map((x) => <option key={x} value={x}>{x}</option>)}
          </select>
          <select aria-label="Source" className="h-8 rounded-md border bg-background px-2 text-xs" value={source} onChange={(e) => reset(() => setSource(e.target.value))}>
            <option value="">Any source</option>
            <option value="alerts">Alerts</option>
            <option value="velociraptor">Velociraptor</option>
            <option value="manual">Added by hand</option>
            <option value="import">CSV import</option>
          </select>
          <div className="relative lg:ml-auto lg:w-72">
            <Search className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-subtle" aria-hidden />
            <Input aria-label="Search assets" placeholder="Host name, IP, owner, tag" className="h-8 pl-8 text-xs" value={q} onChange={(e) => reset(() => setQ(e.target.value))} />
          </div>
        </div>
        {list.isPending ? <LoadingState /> : list.isError ? <ErrorState error={list.error} onRetry={() => void list.refetch()} /> :
          list.data.items.length === 0 ? (
            <EmptyState title={crit || env || source || search ? "No assets match these filters" : "No assets yet"}>
              {crit || env || source || search ? "Clear a filter to see more." : "Hosts appear here after the next discovery pass over incoming alerts, or add them by hand or by CSV import."}
            </EmptyState>
          ) : (
            <>
              <div className="overflow-x-auto">
                <Table>
                  <TableHeader><TableRow>
                    <TableHead className="pl-4">Host</TableHead><TableHead>Criticality</TableHead><TableHead>Environment</TableHead>
                    <TableHead>Owner</TableHead><TableHead className="text-right">Alerts, 30 d</TableHead><TableHead>Sources</TableHead><TableHead>Last seen</TableHead>
                  </TableRow></TableHeader>
                  <TableBody>
                    {list.data.items.map((a) => (
                      <TableRow key={a.id} className="group">
                        <TableCell className="max-w-sm py-2.5 pl-4">
                          <Link href={`/assets/${a.id}`} className="line-clamp-1 font-mono text-[13px] font-medium group-hover:text-primary hover:underline">{a.hostname}</Link>
                          <span className="line-clamp-1 text-[11px] text-subtle">{[a.ips.slice(0, 2).join(", "), a.os].filter(Boolean).join(" · ") || "—"}</span>
                        </TableCell>
                        <TableCell><CriticalityLabel value={a.criticality} /></TableCell>
                        <TableCell className="text-xs">{a.environment ?? <span className="text-subtle">—</span>}</TableCell>
                        <TableCell className="text-xs">{a.owner ?? <span className="text-subtle">—</span>}{a.business_unit && <span className="block text-[11px] text-subtle">{a.business_unit}</span>}</TableCell>
                        <TableCell className="tabular text-right text-xs font-medium">{a.alerts_30d}</TableCell>
                        <TableCell className="text-[11px] text-muted-foreground">{Object.keys(a.sources).map(sourceLabel).join(", ") || "—"}</TableCell>
                        <TableCell className="text-xs whitespace-nowrap text-muted-foreground" title={formatDateTime(a.last_seen_at)}>{a.last_seen_at ? formatRelative(a.last_seen_at) : "never"}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
              <Pagination page={page} pageSize={PAGE_SIZE} total={list.data.total} onPage={setPage} />
            </>
          )}
      </div>
      {dialog === "add" && <AssetDialog onClose={() => setDialog(null)} />}
      {dialog === "import" && <ImportDialog onClose={() => setDialog(null)} />}
    </>
  )
}
