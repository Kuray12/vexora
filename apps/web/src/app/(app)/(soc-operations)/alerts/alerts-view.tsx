"use client"

import { keepPreviousData, useQuery } from "@tanstack/react-query"
import Link from "next/link"
import { useRouter, useSearchParams } from "next/navigation"
import { Bookmark, MousePointerClick, Plus, Search, X } from "lucide-react"
import { useMemo, useState, useSyncExternalStore, type ReactNode } from "react"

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
  label: string; options: { value: string | null; label: string; dot?: string }[]; value: string | null; onChange: (v: string | null) => void
}) {
  return (
    <div className="flex flex-wrap rounded-lg border bg-background p-0.5" role="group" aria-label={label}>
      {options.map((o) => (
        <button key={o.label} type="button" onClick={() => onChange(o.value)} aria-pressed={value === o.value}
          className={cn("inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-xs transition-colors",
            value === o.value ? "bg-secondary font-medium text-foreground" : "text-muted-foreground hover:text-foreground")}>
          {o.dot && <span className={cn("size-1.5 rounded-full", o.dot)} aria-hidden />}
          {o.label}
        </button>
      ))}
    </div>
  )
}

function Cell({ label, value, tone, sub, children }: { label: string; value: number | null | undefined; tone?: string; sub?: string; children?: ReactNode }) {
  return (
    <div className="flex min-w-0 flex-col gap-2 px-5 py-4">
      <p className="text-xs font-medium text-muted-foreground">{label}</p>
      <p className={cn("text-2xl leading-none font-semibold tabular", tone)}>{value ?? "—"}</p>
      {children}
      {sub && <p className="truncate text-[11px] text-muted-foreground">{sub}</p>}
    </div>
  )
}

function Bar({ parts }: { parts: { key: string; n: number; cls: string }[] }) {
  const total = parts.reduce((a, p) => a + p.n, 0)
  if (!total) return <div className="h-1.5 rounded-full bg-muted" />
  return (
    <div className="flex h-1.5 gap-px overflow-hidden rounded-full bg-muted" role="img" aria-label={parts.filter((p) => p.n).map((p) => `${p.n} ${p.key}`).join(", ")}>
      {parts.filter((p) => p.n).map((p) => <span key={p.key} className={p.cls} style={{ width: `${(p.n / total) * 100}%` }} title={`${p.n} ${p.key}`} />)}
    </div>
  )
}

function Share({ n, total, cls }: { n: number; total: number; cls: string }) {
  return <div className="h-1.5 overflow-hidden rounded-full bg-muted"><div className={cn("h-full rounded-full", cls)} style={{ width: `${total ? (n / total) * 100 : 0}%` }} /></div>
}

const STATUS_BAR: Record<string, string> = {
  new: "bg-primary", investigating: "bg-sev-medium", triaged: "bg-violet-500", resolved: "bg-emerald-500", false_positive: "bg-muted-foreground",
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
  const pct = (n: number | undefined) => (s?.total ? `${Math.round(((n ?? 0) / s.total) * 100)}% of all alerts` : undefined)
  return (
    <>
      <PageHeader title="Alerts" description="Alerts ingested from connected SIEM platforms. Source identifiers, timestamps and severity levels are preserved exactly as received." />
      {noConnector && (
        <div className="mb-4 rounded-md border bg-muted/50 px-3 py-2 text-xs text-muted-foreground">
          No SIEM connector is configured. {can("integrations.create") && <Link href="/integrations/siem" className="text-primary hover:underline">Add one</Link>}
        </div>
      )}

      <div className="mb-5 grid grid-cols-2 divide-x overflow-hidden rounded-lg border bg-card lg:grid-cols-4 [&>*:nth-child(n+3)]:border-t lg:[&>*:nth-child(n+3)]:border-t-0" data-testid="alert-stats">
        <Cell label="Total" value={s?.total} sub={s ? SEVERITY_ORDER.filter((x) => s.by_severity[x]).map((x) => `${s.by_severity[x]} ${SEV_LABEL[x].toLowerCase()}`).join(" · ") || "all ingested alerts" : "all ingested alerts"}>
          <Bar parts={SEVERITY_ORDER.map((x) => ({ key: SEV_LABEL[x], n: s?.by_severity[x] ?? 0, cls: DOT[x] }))} />
        </Cell>
        <Cell label="Critical" value={s?.by_severity.critical ?? (s ? 0 : null)} tone={s?.by_severity.critical ? "text-sev-critical" : undefined} sub={pct(s?.by_severity.critical)} />
        <Cell label="High" value={s?.by_severity.high ?? (s ? 0 : null)} tone={s?.by_severity.high ? "text-sev-high" : undefined} sub={pct(s?.by_severity.high)} />
        <Cell label="Unresolved" value={s?.unresolved} tone={s?.unresolved ? "text-sev-medium" : undefined} sub="new, investigating or triaged">
          <Bar parts={ALERT_STATUSES.map((x) => ({ key: STATUS_LABEL[x], n: s?.by_status[x] ?? 0, cls: STATUS_BAR[x] ?? "bg-muted-foreground" }))} />
        </Cell>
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

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_400px]">
        <div className="min-w-0 overflow-hidden rounded-lg border bg-card">
          <div className="flex flex-col gap-2.5 border-b bg-muted/20 p-3">
            <div className="flex flex-wrap items-center gap-2">
              <Segment label="Severity filter" value={severity} onChange={(v) => reset(() => setSeverity(v))}
                options={[{ value: null, label: "All severities" }, ...SEVERITY_ORDER.map((x) => ({ value: x, label: SEV_LABEL[x], dot: DOT[x] }))]} />
              <Segment label="Status filter" value={status} onChange={(v) => reset(() => setStatus(v))}
                options={[{ value: null, label: "All statuses" }, ...ALERT_STATUSES.map((x) => ({ value: x, label: STATUS_LABEL[x] }))]} />
            </div>
            <div className="flex flex-wrap items-center gap-2 text-xs" aria-label="Saved views">
              <Bookmark className="size-3.5 text-subtle" />
              <span className="text-muted-foreground">Saved views</span>
              {views.length === 0 && naming === null && <span className="text-subtle">none yet</span>}
              {views.map((v) => (
                <span key={v.name} className="inline-flex items-center overflow-hidden rounded-full border bg-background">
                  <button type="button" className="px-2.5 py-0.5 hover:bg-muted" onClick={() => applyView(v)}>{v.name}</button>
                  <button type="button" aria-label={`Delete view ${v.name}`} className="border-l px-1.5 py-0.5 text-subtle hover:text-foreground" onClick={() => removeView(v.name)}><X className="size-3" /></button>
                </span>
              ))}
              {naming === null ? (
                <Button size="xs" variant="ghost" className="text-muted-foreground" onClick={() => setNaming("")}><Plus className="size-3" /> Save current view</Button>
              ) : (
                <form className="flex items-center gap-1" onSubmit={(e) => { e.preventDefault(); if (naming.trim()) saveView(naming.trim()) }}>
                  <Input autoFocus aria-label="View name" placeholder="View name" className="h-7 w-40 bg-background text-xs" maxLength={40} value={naming} onChange={(e) => setNaming(e.target.value)} />
                  <Button size="xs" type="submit" disabled={!naming.trim()}>Save</Button>
                  <Button size="xs" variant="ghost" type="button" onClick={() => setNaming(null)}>Cancel</Button>
                </form>
              )}
              <div className="ml-auto flex items-center gap-2">
                {connector && (
                  <span className="flex items-center gap-1 text-xs">
                    <Badge variant="outline">{connectors.data?.find((c) => c.id === connector)?.name ?? "connector"}</Badge>
                    <Button variant="ghost" size="icon-xs" aria-label="Clear connector filter" onClick={() => reset(() => setConnector(null))}><X className="size-3" /></Button>
                  </span>
                )}
                <div className="relative w-64">
                  <Search className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-subtle" aria-hidden />
                  <Input aria-label="Search alerts" placeholder="Search title, rule, asset" className="h-8 bg-background pl-8 text-xs" value={q} onChange={(e) => reset(() => setQ(e.target.value))} />
                </div>
                <span className="whitespace-nowrap text-subtle tabular">{(alerts.data?.total ?? 0).toLocaleString()} matching</span>
              </div>
            </div>
          </div>
          {alerts.isPending ? <LoadingState /> : alerts.isError ? <ErrorState error={alerts.error} onRetry={() => void alerts.refetch()} /> :
            items.length === 0 ? <EmptyState title={noConnector ? "No alerts: no SIEM connector configured" : "No alerts match these filters"} /> : (
              <>
                <div className="flex items-center gap-3 border-b bg-muted/30 py-2 pr-4 pl-5 text-xs font-medium text-muted-foreground">
                  {canBulk && <Checkbox aria-label="Select all alerts on this page" checked={allChecked}
                    onCheckedChange={(v) => setSelected(v ? new Set(items.map((a) => a.id)) : new Set())} />}
                  <span className="flex-1">Alert</span>
                  <span className="hidden w-52 text-right sm:block">Severity · Status</span>
                  <span className="w-20 text-right">Time</span>
                </div>
                <ul className="divide-y" data-testid="alert-list">
                  {items.map((a) => (
                    <li key={a.id} className={cn("relative flex items-center gap-3 py-2 pr-4 pl-5 transition-colors hover:bg-muted/40", focus === a.id && "bg-primary/5")}>
                      <span aria-hidden className={cn("absolute inset-y-1.5 left-0 w-[3px] rounded-r-full", DOT[a.severity] ?? "bg-sev-info", focus !== a.id && "opacity-70")} />
                      {canBulk && <Checkbox aria-label={`Select ${a.title}`} checked={selected.has(a.id)} onCheckedChange={() => toggle(a.id)} />}
                      <button type="button" onClick={() => open(a)} className="flex min-w-0 flex-1 items-center gap-3 text-left" aria-current={focus === a.id || undefined}>
                        <span className="min-w-0 flex-1">
                          <span className={cn("line-clamp-1 text-[13px] font-medium", focus === a.id && "text-primary")}>{a.title}</span>
                          <span className="mt-0.5 flex min-w-0 items-center gap-1.5 text-[11px] text-muted-foreground">
                            <span className="truncate">{a.connector_name ?? a.source_vendor}</span>
                            {a.asset && <><span className="text-subtle">·</span><span className="truncate font-mono">{a.asset}</span></>}
                            {a.rule_id && <><span className="text-subtle">·</span><span className="shrink-0 font-mono text-subtle">rule {a.rule_id}</span></>}
                          </span>
                        </span>
                        <span className="hidden w-52 shrink-0 flex-wrap items-center justify-end gap-1 sm:flex">
                          {a.triage?.confidence && (
                            <Badge variant="ai" className="font-mono text-[10px]" title={`AI triage: ${a.triage.verdict ?? ""}, confidence ${a.triage.confidence}`}>AI {CONF_SHORT[a.triage.confidence] ?? a.triage.confidence}</Badge>
                          )}
                          <SeverityBadge severity={a.severity} />
                          <AlertStatusBadge status={a.status} />
                        </span>
                        <span className="w-20 shrink-0 text-right text-[11px] whitespace-nowrap text-muted-foreground tabular" title={formatDateTime(a.event_time)}>{formatRelative(a.event_time)}</span>
                      </button>
                    </li>
                  ))}
                </ul>
                <div className="flex items-center justify-between border-t bg-muted/20 px-4 text-xs text-muted-foreground">
                  <span>Showing {items.length} of {alerts.data.total.toLocaleString()} alerts</span>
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
              <div className="overflow-hidden rounded-lg border bg-card">
                <div className="flex flex-col items-center border-b px-6 py-8 text-center">
                  <span className="mb-3 flex size-11 items-center justify-center rounded-lg border bg-background text-muted-foreground"><MousePointerClick className="size-5" /></span>
                  <p className="text-sm font-medium">Select an alert to investigate</p>
                  <p className="mt-1 text-xs text-muted-foreground">The panel shows the triage assessment, related entities, recent related alerts and recommended actions, and lets you update the status.</p>
                </div>
                {s && s.total > 0 && (
                  <div className="p-5">
                    <p className="mb-3 text-xs font-medium text-muted-foreground">Queue by status</p>
                    <ul className="space-y-2.5">
                      {ALERT_STATUSES.map((x) => (
                        <li key={x}>
                          <button type="button" onClick={() => reset(() => setStatus(x))} className="group w-full text-left">
                            <span className="mb-1 flex items-center justify-between text-xs"><span className="text-muted-foreground group-hover:text-foreground">{STATUS_LABEL[x]}</span><span className="font-medium tabular">{(s.by_status[x] ?? 0).toLocaleString()}</span></span>
                            <Share n={s.by_status[x] ?? 0} total={s.total} cls={STATUS_BAR[x] ?? "bg-muted-foreground"} />
                          </button>
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      </div>
    </>
  )
}
