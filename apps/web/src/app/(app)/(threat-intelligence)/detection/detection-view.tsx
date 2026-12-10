"use client"

import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import Link from "next/link"
import { useRouter, useSearchParams } from "next/navigation"
import { Copy, Download, Pencil, Plus, Search, Trash2 } from "lucide-react"
import { useState } from "react"
import { toast } from "sonner"

import { ConfirmDialog } from "@/components/common/confirm-dialog"
import { Pagination } from "@/components/common/pagination"
import { PageHeader } from "@/components/layout/page-header"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { StatTile } from "@/components/ui/stat-tile"
import { EmptyState, ErrorState, LoadingState } from "@/components/ui/states"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { api, apiUrl } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import { type ActorFacets, type Coverage, type CoverageRow, RULE_STATUS_VARIANT, type RuleRow, type RuleStatus } from "@/lib/detection"
import { formatRelative } from "@/lib/format"
import { toastError, useDebounced } from "@/lib/hooks"
import type { Page } from "@/lib/types"
import { cn } from "@/lib/utils"

import { AnalyticsTab } from "./analytics-tab"
import { LibraryTab } from "./library-tab"

const PAGE_SIZE = 50
const STATUSES: RuleStatus[] = ["draft", "review", "approved", "deprecated"]

export function DetectionView() {
  const params = useSearchParams()
  const router = useRouter()
  const { can } = useAuth()
  const raw = params.get("tab")
  const tab = raw === "coverage" ? "coverage" : raw === "rules" ? "rules" : raw === "analytics" ? "analytics" : "library"
  return (
    <>
      <PageHeader title="Detection Engineering"
        description="Sigma rule library with validation, read-only backtests against your SIEM and a four-eyes review. VEXORA never deploys rules: approved rules are exported for you to deploy."
        actions={tab === "rules" && (
          <div className="flex gap-2">
            <Button variant="outline" asChild><a href={apiUrl("/detection/export")} download><Download className="size-4" /> Export approved</a></Button>
            {can("detection.manage") && <Button asChild><Link href="/detection/rules/new"><Plus className="size-4" /> New rule</Link></Button>}
          </div>
        )} />
      <div className="mb-4 flex gap-1" role="tablist" aria-label="Detection view">
        {(["library", "analytics", "rules", "coverage"] as const).map((t) => (
          <button key={t} type="button" role="tab" aria-selected={tab === t} onClick={() => router.replace(`/detection?tab=${t}`)}
            className={cn("rounded-md px-3 py-1.5 text-sm", tab === t ? "bg-primary text-primary-foreground" : "text-muted-foreground hover:bg-muted")}>
            {t === "library" ? "Rule library" : t === "analytics" ? "VEXORA analytics" : t === "rules" ? "My rules" : "ATT&CK coverage"}
          </button>
        ))}
      </div>
      {tab === "library" ? <LibraryTab initialRule={params.get("rule")} /> : tab === "analytics" ? <AnalyticsTab /> : tab === "rules" ? <RulesTab /> : <CoverageTab />}
    </>
  )
}

function RulesTab() {
  const { can } = useAuth()
  const manage = can("detection.manage")
  const router = useRouter()
  const qc = useQueryClient()
  const [toDelete, setToDelete] = useState<RuleRow | null>(null)
  const copy = useMutation({
    mutationFn: (id: string) => api<{ id: string }>(`/detection/rules/${id}/copy`, { method: "POST" }),
    onSuccess: (r) => { toast.success("Copied as a new draft"); router.push(`/detection/rules/${r.id}`) },
    onError: (e) => toastError(e),
  })
  const remove = useMutation({
    mutationFn: (id: string) => api(`/detection/rules/${id}`, { method: "DELETE" }),
    onSuccess: () => { toast.success("Rule deleted"); void qc.invalidateQueries({ queryKey: ["detection", "rules"] }) },
    onError: (e) => toastError(e),
  })
  const [status, setStatus] = useState<RuleStatus | null>(null)
  const [q, setQ] = useState("")
  const [page, setPage] = useState(1)
  const search = useDebounced(q)
  const list = useQuery({
    queryKey: ["detection", "rules", { status, search, page }], placeholderData: keepPreviousData,
    queryFn: () => api<Page<RuleRow>>("/detection/rules", { query: { page, page_size: PAGE_SIZE, ...(status ? { status } : {}), ...(search ? { q: search } : {}) } }),
  })
  return (
    <>
    <ConfirmDialog open={toDelete !== null} onOpenChange={(o) => !o && setToDelete(null)} title="Delete rule"
      description={`"${toDelete?.title}" and its fixtures and version history are removed. The deletion is audited; alerts it already raised are kept.`}
      confirmLabel="Delete" destructive onConfirm={async () => { await remove.mutateAsync(toDelete!.id); setToDelete(null) }} />
    <div className="rounded-lg border bg-card">
      <div className="flex flex-col gap-2 border-b p-2 lg:flex-row lg:items-center">
        <div className="flex flex-wrap gap-1" role="group" aria-label="Status filter">
          {[null, ...STATUSES].map((s) => (
            <button key={s ?? "all"} type="button" aria-pressed={status === s} onClick={() => { setStatus(s); setPage(1) }}
              className={cn("rounded-md px-2 py-1 text-xs capitalize", status === s ? "bg-secondary text-foreground" : "text-muted-foreground hover:bg-muted")}>{s ?? "all"}</button>
          ))}
        </div>
        <div className="relative lg:ml-auto lg:w-64">
          <Search className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-subtle" aria-hidden />
          <Input aria-label="Search rules" placeholder="Title or rule content" className="h-8 pl-8 text-xs" value={q} onChange={(e) => { setQ(e.target.value); setPage(1) }} />
        </div>
      </div>
      {list.isPending ? <LoadingState /> : list.isError ? <ErrorState error={list.error} /> :
        list.data.items.length === 0 ? <EmptyState title="No detection rules">Write a Sigma rule, or draft one with AI from an alert&apos;s investigation panel.</EmptyState> : (
          <>
            <div className="overflow-x-auto" data-testid="rule-table">
              <Table>
                <TableHeader><TableRow><TableHead>Rule</TableHead><TableHead>Status</TableHead><TableHead>Level</TableHead><TableHead>Log source</TableHead><TableHead>ATT&amp;CK</TableHead><TableHead className="text-right">Backtest</TableHead><TableHead>Updated</TableHead>{manage && <TableHead className="w-28" />}</TableRow></TableHeader>
                <TableBody>
                  {list.data.items.map((r) => (
                    <TableRow key={r.id}>
                      <TableCell className="max-w-sm">
                        <Link href={`/detection/rules/${r.id}`} className="font-medium hover:underline">{r.title}</Link>
                        <span className="ml-1.5 inline-flex gap-1">
                          {!r.valid && <Badge variant="critical">invalid</Badge>}
                          {r.origin === "ai" && <Badge variant="ai">AI draft</Badge>}
                          {r.self_approved && <Badge variant="warning">self-approved</Badge>}
                        </span>
                      </TableCell>
                      <TableCell><Badge variant={RULE_STATUS_VARIANT[r.status]} className="capitalize">{r.status}</Badge></TableCell>
                      <TableCell className="text-xs capitalize">{r.level ?? "—"}</TableCell>
                      <TableCell className="font-mono text-[11px] text-muted-foreground">{Object.values(r.logsource).join(" / ") || "—"}</TableCell>
                      <TableCell className="font-mono text-[11px]">{r.techniques.join(", ") || "—"}</TableCell>
                      <TableCell className="tabular text-right text-xs">{r.backtest_hits ?? "—"}{r.enabled && <Badge variant="success" className="ml-1">running</Badge>}</TableCell>
                      <TableCell className="text-xs whitespace-nowrap">{formatRelative(r.updated_at)}{r.updated_by && <span className="text-subtle"> · {r.updated_by}</span>}</TableCell>
                      {manage && (
                        <TableCell className="whitespace-nowrap">
                          <Button size="icon-xs" variant="ghost" aria-label={`Edit ${r.title}`} title="Edit" asChild><Link href={`/detection/rules/${r.id}`}><Pencil className="size-3.5" /></Link></Button>
                          <Button size="icon-xs" variant="ghost" aria-label={`Copy ${r.title}`} title="Copy" disabled={copy.isPending} onClick={() => copy.mutate(r.id)}><Copy className="size-3.5" /></Button>
                          <Button size="icon-xs" variant="ghost" aria-label={`Delete ${r.title}`} title={r.enabled ? "Disable the rule before deleting it" : "Delete"} disabled={r.enabled} onClick={() => setToDelete(r)}><Trash2 className="size-3.5 text-sev-critical" /></Button>
                        </TableCell>
                      )}
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
            <Pagination page={page} pageSize={PAGE_SIZE} total={list.data.total} onPage={setPage} />
          </>
        )}
    </div>
    </>
  )
}

const STATUS_STYLE: Record<CoverageRow["status"], string> = {
  rule: "border-sev-low/40 bg-sev-low/10",
  observed: "border-sev-info/40 bg-sev-info/10",
  gap: "border-sev-critical/40 bg-sev-critical/10",
}

function CoverageTab() {
  const { can } = useAuth()
  const ti = can("threat_intel.read")
  const [scope, setScope] = useState<"sighted" | "all" | "target">(ti ? "sighted" : "all")
  const [target, setTarget] = useState("")
  const [days, setDays] = useState(90)
  const facets = useQuery({ queryKey: ["actors", "facets"], enabled: ti, queryFn: () => api<ActorFacets>("/threat-intel/actors/facets") })
  const cov = useQuery({
    queryKey: ["detection", "coverage", { scope, target, days }], enabled: scope !== "target" || !!target, placeholderData: keepPreviousData,
    queryFn: () => api<Coverage>("/detection/coverage", { query: { scope, days, ...(scope === "target" ? { target } : {}) } }),
  })
  const c = cov.data
  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center gap-2 rounded-lg border bg-card p-2 text-xs">
        <span className="text-subtle">Techniques used by</span>
        <select aria-label="Coverage scope" className="h-8 rounded-md border bg-background px-2" value={scope} onChange={(e) => setScope(e.target.value as typeof scope)}>
          {ti && <option value="sighted">actors seen in my alerts</option>}
          {ti && <option value="target">actors targeting…</option>}
          <option value="all">{ti ? "all actors in my TI sources" : "my rules and alerts only"}</option>
        </select>
        {scope === "target" && (
          <select aria-label="Target" className="h-8 max-w-56 rounded-md border bg-background px-2" value={target} onChange={(e) => setTarget(e.target.value)}>
            <option value="">choose a sector / country…</option>
            {facets.data?.targets.map((t) => <option key={`${t.kind}:${t.value}`} value={t.value}>{t.value} ({t.kind}, {t.actors} actors)</option>)}
          </select>
        )}
        <span className="ml-2 text-subtle">alerts from the last</span>
        <select aria-label="Alert window" className="h-8 rounded-md border bg-background px-2" value={days} onChange={(e) => setDays(Number(e.target.value))}>
          {[30, 90, 180, 365].map((d) => <option key={d} value={d}>{d} days</option>)}
        </select>
      </div>
      {scope === "target" && !target ? <div className="rounded-lg border bg-card"><EmptyState title="Choose a target to scope the coverage" /></div> :
        cov.isPending ? <LoadingState /> : cov.isError ? <ErrorState error={cov.error} /> : c && (
          <>
            <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
              <StatTile label="Techniques in scope" value={c.summary.in_scope} hint={c.threat_informed ? `${c.summary.actors_in_scope} actors` : "from rules and alerts"} />
              <StatTile label="Approved / enabled rule" value={c.summary.rule} tone="success" />
              <StatTile label="Seen in alerts only" value={c.summary.observed} />
              <StatTile label="No rule, no alert" value={c.summary.gap} tone="critical" />
            </div>
            <p className="text-xs text-muted-foreground" data-testid="coverage-note">
              <span className="font-medium">How to read this:</span> &quot;Approved rule&quot; = an approved custom rule, an enabled SigmaHQ library rule or an enabled VEXORA analytic is tagged with the technique (or its parent).
              &quot;Seen in alerts&quot; = your SIEM raised an alert tagged with it in the window. &quot;No rule, no alert&quot; is a gap in what VEXORA can show,
              not proof the technique is undetected: your SIEM&apos;s own rule set may cover it.
            </p>
            {c.techniques.length === 0 ? <div className="rounded-lg border bg-card"><EmptyState title="Nothing in scope">{scope === "sighted" ? "No attributed indicator has matched your alerts, so no actor is in scope. Try a target or all actors." : "No technique data yet."}</EmptyState></div> : (
              <div className="overflow-x-auto rounded-lg border bg-card p-2" data-testid="coverage-matrix">
                <div className="grid min-w-[1100px] auto-cols-fr grid-flow-col gap-1.5">
                  {c.tactics.map((tac) => {
                    const ts = c.techniques.filter((t) => t.tactics.includes(tac))
                    return (
                      <div key={tac} className="flex flex-col gap-1">
                        <p className="sticky top-0 border-b pb-1 text-[11px] font-medium capitalize">{tac.replaceAll("-", " ")} <span className="text-subtle">({ts.length})</span></p>
                        {ts.map((t) => <Cell key={t.technique} t={t} threat={c.threat_informed} />)}
                      </div>
                    )
                  })}
                  {c.techniques.some((t) => !t.tactics.length) && (
                    <div className="flex flex-col gap-1">
                      <p className="border-b pb-1 text-[11px] font-medium">Unmapped</p>
                      {c.techniques.filter((t) => !t.tactics.length).map((t) => <Cell key={t.technique} t={t} threat={c.threat_informed} />)}
                    </div>
                  )}
                </div>
              </div>
            )}
          </>
        )}
    </div>
  )
}

function Cell({ t, threat }: { t: CoverageRow; threat: boolean }) {
  const label = t.status === "rule" ? `approved rule${t.rule_via_parent ? " (parent technique)" : ""}` : t.status === "observed" ? `${t.alerts} alerts, no approved rule` : "no rule, no alert"
  return (
    <div className={cn("rounded-sm border px-1.5 py-1 text-[11px]", STATUS_STYLE[t.status])} title={`${t.technique} ${t.name ?? ""}: ${label}${t.pending_rules ? ` · ${t.pending_rules} rule(s) in draft/review` : ""}`}>
      <p className="font-mono">{t.technique}{threat && t.actors > 0 && <Link className="float-right text-primary hover:underline" href={`/intel/actors?technique=${t.technique}`}>{t.actors}</Link>}</p>
      {t.name && <p className="line-clamp-2 leading-tight text-muted-foreground">{t.name}</p>}
      <p className="mt-0.5 text-[10px] text-subtle">{label}</p>
    </div>
  )
}
