"use client"

import { keepPreviousData, useQuery } from "@tanstack/react-query"
import Link from "next/link"
import { useRouter, useSearchParams } from "next/navigation"
import { Bookmark, Plus, Search, X } from "lucide-react"
import { useMemo, useState, useSyncExternalStore } from "react"

import { AlertRail } from "@/components/soc-operations/alerts/alert-rail"
import { ALERT_STATUSES, AlertStatusBadge, SeverityBadge, STATUS_LABEL } from "@/components/soc-operations/alerts/severity-badge"
import { allowedTargets, StatusControl } from "@/components/soc-operations/alerts/status-control"
import { AddToInvestigationDialog, CreateInvestigationDialog } from "@/components/soc-operations/investigations/investigation-dialogs"
import { Pagination } from "@/components/common/pagination"
import { PageHeader } from "@/components/layout/page-header"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Input } from "@/components/ui/input"
import { StatTile } from "@/components/ui/stat-tile"
import { EmptyState, ErrorState, LoadingState } from "@/components/ui/states"
import { api } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import { formatDateTime, formatRelative } from "@/lib/format"
import { useDebounced } from "@/lib/hooks"
import { SEVERITY_ORDER, type AlertItem, type AlertStats, type Connector } from "@/lib/integrations"
import type { Page } from "@/lib/types"
import { cn } from "@/lib/utils"

const PAGE_SIZE = 25
const VIEWS_KEY = "vexora.alerts.saved-views"
const SEV_LABEL: Record<string, string> = { critical: "Critical", high: "High", medium: "Medium", low: "Low", informational: "Info" }
const DOT: Record<string, string> = {
  critical: "bg-sev-critical", high: "bg-sev-high", medium: "bg-sev-medium", low: "bg-sev-low", informational: "bg-sev-info",
}
const CONF_SHORT: Record<string, string> = { low: "LOW", medium: "MED", high: "HIGH" }

interface SavedView { name: string; severity: string | null; status: string | null; q: string }

// Saved views are a per-browser convenience; storage may be unavailable (private mode).
const viewListeners = new Set<() => void>()
function subscribeViews(cb: () => void) {
  viewListeners.add(cb)
  window.addEventListener("storage", cb)
  return () => { viewListeners.delete(cb); window.removeEventListener("storage", cb) }
}
function viewsSnapshot(): string {
  try { return localStorage.getItem(VIEWS_KEY) ?? "[]" } catch { return "[]" }
}
function writeViews(v: SavedView[]) {
  try { localStorage.setItem(VIEWS_KEY, JSON.stringify(v)) } catch { /* not persisted */ }
  viewListeners.forEach((l) => l())
}

function Segment({ label, options, value, onChange }: {
  label: string; options: { value: string | null; label: string }[]; value: string | null; onChange: (v: string | null) => void
}) {
  return (
    <div className="flex flex-wrap gap-1" role="group" aria-label={label}>
      {options.map((o) => (
        <button key={o.label} type="button" onClick={() => onChange(o.value)} aria-pressed={value === o.value}
          className={cn("rounded-md px-2.5 py-1 text-xs transition-colors",
            value === o.value ? "bg-primary text-primary-foreground" : "text-muted-foreground hover:bg-muted hover:text-foreground")}>
          {o.label}
        </button>
      ))}
    </div>
  )
}

export function AlertsView() {
  const { can } = useAuth()
  const router = useRouter()
  const params = useSearchParams()
  const [connector, setConnector] = useState<string | null>(() => params.get("connector"))
  const [severity, setSeverity] = useState<string | null>(null)
  const [status, setStatus] = useState<string | null>(null)
  const [q, setQ] = useState("")
  const [page, setPage] = useState(1)
  const [selected, setSelected] = useState<Set<string>>(new Set())
  const [focus, setFocus] = useState<string | null>(null)
  const rawViews = useSyncExternalStore(subscribeViews, viewsSnapshot, () => "[]")
  const views = useMemo<SavedView[]>(() => { try { return JSON.parse(rawViews) as SavedView[] } catch { return [] } }, [rawViews])
  const [naming, setNaming] = useState<string | null>(null)
  const [invDialog, setInvDialog] = useState<"create" | "add" | null>(null)
  const search = useDebounced(q)

  const connectors = useQuery({
    queryKey: ["connectors"], queryFn: () => api<Connector[]>("/integrations/connectors"),
    enabled: can("integrations.read"),
  })
  const stats = useQuery({ queryKey: ["alerts", "stats", "all"], queryFn: () => api<AlertStats>("/alerts/stats", { query: { hours: 0 } }), refetchInterval: 15_000 })
  const alerts = useQuery({
    queryKey: ["alerts", { connector, severity, status, search, page }],
    queryFn: () => {
      const qs = new URLSearchParams({ page: String(page), page_size: String(PAGE_SIZE) })
      if (connector) qs.set("connector_id", connector)
      if (search) qs.set("q", search)
      if (severity) qs.append("severity", severity)
      if (status) qs.append("status", status)
      return api<Page<AlertItem>>(`/alerts?${qs.toString()}`)
    },
    placeholderData: keepPreviousData,
    refetchInterval: 15_000,
  })
  const inPage = alerts.data?.items.find((a) => a.id === focus)
  const focused = useQuery({
    queryKey: ["alert", focus], queryFn: () => api<AlertItem>(`/alerts/${focus}`),
    enabled: !!focus && !inPage,
  })
  const focusAlert = inPage ?? focused.data

  const reset = (f: () => void) => { f(); setPage(1); setSelected(new Set()) }
  const noConnector = connectors.data !== undefined && connectors.data.length === 0
  const items = alerts.data?.items ?? []
  const allChecked = items.length > 0 && items.every((a) => selected.has(a.id))
  const canBulk = allowedTargets(null, can).length > 0 || can("investigation.execute")

  function open(a: AlertItem) {
    // Narrow screens have no room for the rail: go to the detail page instead.
    if (window.matchMedia("(min-width: 1280px)").matches) setFocus(a.id)
    else router.push(`/alerts/${a.id}`)
  }
  function toggle(id: string) {
    setSelected((s) => { const n = new Set(s); if (n.has(id)) n.delete(id); else n.add(id); return n })
  }
  function saveView(name: string) {
    const v = [...views.filter((x) => x.name !== name), { name, severity, status, q }]
    writeViews(v); setNaming(null)
  }
  function applyView(v: SavedView) { reset(() => { setSeverity(v.severity); setStatus(v.status); setQ(v.q) }) }
  function removeView(name: string) { writeViews(views.filter((x) => x.name !== name)) }

  const s = stats.data
  return (
    <>
      <PageHeader title="Alerts" description="Alerts ingested from connected SIEM platforms. Source identifiers, timestamps and severity levels are preserved exactly as received." />
      {noConnector && (
        <div className="mb-4 rounded-md border bg-muted/50 px-3 py-2 text-xs text-muted-foreground">
          No SIEM connector is configured. {can("integrations.create") && <Link href="/integrations/siem" className="text-primary hover:underline">Add one</Link>}
        </div>
      )}

      <div className="mb-4 grid grid-cols-2 gap-3 lg:grid-cols-4" data-testid="alert-stats">
        <StatTile label="Total" value={s?.total ?? null} hint="all ingested alerts" />
        <StatTile label="Critical" value={s?.by_severity.critical ?? null} tone="critical" />
        <StatTile label="High" value={s?.by_severity.high ?? null} tone="high" />
        <StatTile label="Unresolved" value={s?.unresolved ?? null} tone="warning" hint="new, investigating or triaged" />
      </div>

      <div className="mb-3 flex flex-wrap items-center gap-2 rounded-lg border bg-card px-3 py-2 text-xs" aria-label="Saved views">
        <Bookmark className="size-3.5 text-subtle" />
        <span className="text-muted-foreground">Saved views</span>
        {views.length === 0 && <span className="text-subtle italic">None yet. Save the current filters to come back to them later.</span>}
        {views.map((v) => (
          <span key={v.name} className="inline-flex items-center rounded-md border">
            <button type="button" className="px-2 py-0.5 hover:bg-muted" onClick={() => applyView(v)}>{v.name}</button>
            <button type="button" aria-label={`Delete view ${v.name}`} className="border-l px-1 py-0.5 text-subtle hover:text-foreground" onClick={() => removeView(v.name)}><X className="size-3" /></button>
          </span>
        ))}
        {naming === null ? (
          <Button size="xs" variant="outline" className="border-dashed" onClick={() => setNaming("")}><Plus className="size-3" /> Save current view</Button>
        ) : (
          <form className="flex items-center gap-1" onSubmit={(e) => { e.preventDefault(); if (naming.trim()) saveView(naming.trim()) }}>
            <Input autoFocus aria-label="View name" placeholder="View name" className="h-7 w-40 text-xs" maxLength={40} value={naming} onChange={(e) => setNaming(e.target.value)} />
            <Button size="xs" type="submit" disabled={!naming.trim()}>Save</Button>
            <Button size="xs" variant="ghost" type="button" onClick={() => setNaming(null)}>Cancel</Button>
          </form>
        )}
      </div>

      <div className="mb-3 flex flex-col gap-2 rounded-lg border bg-card p-2 lg:flex-row lg:flex-wrap lg:items-center">
        <Segment label="Severity filter" value={severity} onChange={(v) => reset(() => setSeverity(v))}
          options={[{ value: null, label: "All severities" }, ...SEVERITY_ORDER.map((x) => ({ value: x, label: SEV_LABEL[x] }))]} />
        <span className="hidden h-5 w-px bg-border lg:block" />
        <Segment label="Status filter" value={status} onChange={(v) => reset(() => setStatus(v))}
          options={[{ value: null, label: "All statuses" }, ...ALERT_STATUSES.map((x) => ({ value: x, label: STATUS_LABEL[x] }))]} />
        <div className="flex items-center gap-2 lg:ml-auto">
          {connector && (
            <span className="flex items-center gap-1 text-xs">
              <Badge variant="outline">{connectors.data?.find((c) => c.id === connector)?.name ?? "connector"}</Badge>
              <Button variant="ghost" size="icon-xs" aria-label="Clear connector filter" onClick={() => reset(() => setConnector(null))}><X className="size-3" /></Button>
            </span>
          )}
          <div className="relative w-full lg:w-56">
            <Search className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-subtle" aria-hidden />
            <Input aria-label="Search alerts" placeholder="Search title, rule, asset" className="h-8 pl-8 text-xs" value={q} onChange={(e) => reset(() => setQ(e.target.value))} />
          </div>
          <span className="text-xs whitespace-nowrap text-subtle tabular">{alerts.data?.total ?? 0} total</span>
        </div>
      </div>

      {selected.size > 0 && canBulk && (
        <div className="mb-3 rounded-lg border border-primary/40 bg-primary/5 p-3" data-testid="bulk-bar">
          <p className="mb-2 flex items-center gap-2 text-xs"><span className="font-medium">{selected.size} selected</span>
            <button type="button" className="text-primary hover:underline" onClick={() => setSelected(new Set())}>clear</button></p>
          <StatusControl ids={[...selected]} current={null} compact onDone={() => setSelected(new Set())} />
          {can("investigation.execute") && (
            <div className="mt-2 flex flex-wrap gap-2 border-t pt-2">
              <Button size="xs" variant="outline" onClick={() => setInvDialog("create")}>Open investigation with selected</Button>
              <Button size="xs" variant="ghost" onClick={() => setInvDialog("add")}>Add selected to investigation</Button>
            </div>
          )}
        </div>
      )}
      {invDialog === "create" && <CreateInvestigationDialog alertIds={[...selected]}
        defaultTitle={selected.size === 1 ? items.find((a) => selected.has(a.id))?.title ?? "" : ""}
        onClose={() => { setInvDialog(null); setSelected(new Set()) }} />}
      {invDialog === "add" && <AddToInvestigationDialog alertIds={[...selected]} onClose={() => { setInvDialog(null); setSelected(new Set()) }} />}

      <div className={cn("grid gap-4", "xl:grid-cols-[minmax(0,1fr)_400px]")}>
        <div className="min-w-0 rounded-lg border bg-card">
          {alerts.isPending ? <LoadingState /> : alerts.isError ? <ErrorState error={alerts.error} onRetry={() => void alerts.refetch()} /> :
            items.length === 0 ? <EmptyState title={noConnector ? "No alerts: no SIEM connector configured" : "No alerts match these filters"} /> : (
              <>
                <div className="flex items-center gap-3 border-b px-3 py-2 text-[11px] font-medium tracking-wide text-subtle uppercase">
                  {canBulk && <Checkbox aria-label="Select all alerts on this page" checked={allChecked}
                    onCheckedChange={(v) => setSelected(v ? new Set(items.map((a) => a.id)) : new Set())} />}
                  <span className="flex-1">Alert</span>
                  <span className="hidden w-48 sm:block">Severity · Status</span>
                  <span className="w-24 text-right">Time</span>
                </div>
                <ul className="divide-y" data-testid="alert-list">
                  {items.map((a) => (
                    <li key={a.id} className={cn("flex items-center gap-3 px-3 py-2.5 transition-colors hover:bg-muted/50", focus === a.id && "bg-muted/70")}>
                      {canBulk && <Checkbox aria-label={`Select ${a.title}`} checked={selected.has(a.id)} onCheckedChange={() => toggle(a.id)} />}
                      <button type="button" onClick={() => open(a)} className="flex min-w-0 flex-1 items-center gap-3 text-left" aria-current={focus === a.id || undefined}>
                        <span className={cn("size-2 shrink-0 rounded-full", DOT[a.severity] ?? "bg-sev-info")} aria-hidden />
                        <span className="min-w-0 flex-1">
                          <span className="line-clamp-1 text-[13px] font-medium">{a.title}</span>
                          <span className="line-clamp-1 font-mono text-[11px] text-muted-foreground">
                            {a.connector_name ?? a.source_vendor}{a.asset ? ` · ${a.asset}` : ""}{a.rule_id ? ` · rule ${a.rule_id}` : ""}
                          </span>
                        </span>
                        <span className="hidden w-48 shrink-0 flex-wrap items-center justify-end gap-1 sm:flex">
                          {a.triage?.confidence && (
                            <Badge variant="ai" className="font-mono text-[10px]" title={`AI triage: ${a.triage.verdict ?? ""}, confidence ${a.triage.confidence}`}>{CONF_SHORT[a.triage.confidence] ?? a.triage.confidence}</Badge>
                          )}
                          <SeverityBadge severity={a.severity} />
                          <AlertStatusBadge status={a.status} />
                        </span>
                        <span className="w-24 shrink-0 text-right text-[11px] text-subtle" title={formatDateTime(a.event_time)}>{formatRelative(a.event_time)}</span>
                      </button>
                    </li>
                  ))}
                </ul>
                <div className="flex items-center justify-between border-t px-3 text-xs text-subtle">
                  <span>Showing {items.length} of {alerts.data.total} alerts</span>
                  <Pagination page={page} pageSize={PAGE_SIZE} total={alerts.data.total} onPage={(p) => { setPage(p); setSelected(new Set()) }} />
                </div>
              </>
            )}
        </div>

        <div className="hidden xl:block">
          <div className="sticky top-4">
            {focusAlert ? (
              <AlertRail key={focusAlert.id} alert={focusAlert} onClose={() => setFocus(null)} onSelect={setFocus} />
            ) : (
              <div className="flex min-h-48 flex-col items-center justify-center rounded-lg border border-dashed bg-card px-6 py-8 text-center">
                <p className="text-sm font-medium">Select an alert to investigate</p>
                <p className="mt-1 text-xs text-muted-foreground">The panel shows the triage assessment, related entities, recent related alerts and recommended actions, and lets you update the status.</p>
              </div>
            )}
          </div>
        </div>
      </div>
    </>
  )
}
