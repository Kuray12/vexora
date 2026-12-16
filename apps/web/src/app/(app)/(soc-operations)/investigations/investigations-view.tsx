"use client"

import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import Link from "next/link"
import { Bot, Briefcase, Download, Flame, Inbox, Loader2, Plus, Search, UserRound, UserX } from "lucide-react"
import { useState, type ReactNode } from "react"
import { toast } from "sonner"

import { AI_ASSESSMENT } from "@/components/ai-intelligence/ai-report"
import { SeverityBadge } from "@/components/soc-operations/alerts/severity-badge"
import { Pagination } from "@/components/common/pagination"
import { CreateInvestigationDialog } from "@/components/soc-operations/investigations/investigation-dialogs"
import { InvestigationStatusBadge, VerdictBadge } from "@/components/soc-operations/investigations/badges"
import { SlaCell } from "@/components/soc-operations/sla/sla-ui"
import { PageHeader } from "@/components/layout/page-header"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { EmptyState, ErrorState, LoadingState } from "@/components/ui/states"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { api, errorLines } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import { formatDateTime, formatRelative, initials } from "@/lib/format"
import { useDebounced } from "@/lib/hooks"
import { STATUS_LABEL, type Investigation, type InvestigationStatus } from "@/lib/investigations"
import type { Page } from "@/lib/types"
import { cn } from "@/lib/utils"

const PAGE_SIZE = 25
const STATUS: { value: string | null; label: string }[] = [
  { value: "active", label: "Active" },
  ...(["open", "in_progress", "concluded", "closed"] as InvestigationStatus[]).map((s) => ({ value: s, label: STATUS_LABEL[s] })),
  { value: null, label: "All" },
]
const ORIGIN: Record<string, { label: string; cls: string }> = {
  ai: { label: "Auto · AI", cls: "border-violet-500/40 bg-violet-500/10 text-violet-500" },
  analyst: { label: "Auto · analyst", cls: "border-sky-500/40 bg-sky-500/10 text-sky-500" },
  manual: { label: "Manual", cls: "border-border bg-muted text-muted-foreground" },
}
type Stats = { by_status: Record<InvestigationStatus, number>; queue?: { active: number; unassigned: number; high_or_critical: number; automatic: number; opened_24h: number } }

function Kpi({ icon: Icon, label, value, tone, hint }: { icon: typeof Inbox; label: string; value: number | undefined; tone?: string; hint: string }) {
  return (
    <div className="rounded-lg border bg-card p-4">
      <p className="flex items-center gap-2 text-xs text-muted-foreground"><span className={cn("flex size-7 items-center justify-center rounded-md bg-primary/10 text-primary", tone)}><Icon className="size-3.5" /></span>{label}</p>
      <p className="mt-2.5 text-[26px] leading-none font-semibold tabular">{value ?? "—"}</p>
      <p className="mt-1.5 text-[11px] text-subtle">{hint}</p>
    </div>
  )
}

function Chip({ on, onClick, children }: { on: boolean; onClick: () => void; children: ReactNode }) {
  return (
    <button type="button" aria-pressed={on} onClick={onClick}
      className={cn("inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs transition-colors", on ? "border-primary bg-primary/10 text-foreground" : "text-muted-foreground hover:bg-muted")}>
      {children}
    </button>
  )
}

const SEV_EDGE: Record<string, string> = {
  critical: "bg-sev-critical", high: "bg-sev-high", medium: "bg-sev-medium", low: "bg-sev-low",
}

export function InvestigationsView() {
  const { can } = useAuth()
  const qc = useQueryClient()
  const [status, setStatus] = useState<string | null>("active")
  const [mine, setMine] = useState(false)
  const [unassigned, setUnassigned] = useState(false)
  const [auto, setAuto] = useState(false)
  const [severity, setSeverity] = useState("")
  const [q, setQ] = useState("")
  const [page, setPage] = useState(1)
  const [creating, setCreating] = useState(false)
  const search = useDebounced(q)

  const stats = useQuery({ queryKey: ["investigations", "stats"], queryFn: () => api<Stats>("/investigations/stats"), refetchInterval: 30_000 })
  const list = useQuery({
    queryKey: ["investigations", { status, mine, unassigned, auto, severity, search, page }],
    queryFn: () => {
      const qs = new URLSearchParams({ page: String(page), page_size: String(PAGE_SIZE) })
      if (status === "active") { qs.append("status", "open"); qs.append("status", "in_progress") } else if (status) qs.append("status", status)
      if (mine) qs.set("mine", "true")
      if (unassigned) qs.set("unassigned", "true")
      if (auto) { qs.append("origin", "ai"); qs.append("origin", "analyst") }
      if (severity) qs.append("severity", severity)
      if (search) qs.set("q", search)
      return api<Page<Investigation>>(`/investigations?${qs.toString()}`)
    },
    placeholderData: keepPreviousData,
    refetchInterval: 20_000,
  })
  const backfill = useMutation({
    mutationFn: () => api<{ cases_created: number; investigations_scanned: number; alerts_scanned: number }>("/investigations/auto/backfill", { method: "POST", query: { days: 7 } }),
    onSuccess: (r) => { toast.success(`${r.cases_created} new case${r.cases_created === 1 ? "" : "s"} from ${r.investigations_scanned + r.alerts_scanned} investigated alerts (last 7 days)`); void qc.invalidateQueries({ queryKey: ["investigations"] }) },
    onError: (e) => toast.error(errorLines(e).join("; ")),
  })
  const k = stats.data?.queue
  const reset = (f: () => void) => { f(); setPage(1) }

  const slaOn = Boolean(list.data?.items.some((i) => i.sla))
  return (
    <>
      <PageHeader
        title="Case Management"
        description="Every alert that is being or has been investigated, by the AI or an analyst, belongs to a case. Cases open automatically (alerts on the same asset within 24 hours share one), collect the AI analysis, notes and evidence, and end with the analyst's verdict."
        actions={can("investigation.execute") && <>
          <Button variant="outline" onClick={() => backfill.mutate()} disabled={backfill.isPending} title="Put alerts investigated in the last 7 days into cases">
            {backfill.isPending ? <Loader2 className="size-4 animate-spin" /> : <Download className="size-4" />} Import investigated alerts
          </Button>
          <Button onClick={() => setCreating(true)}><Plus className="size-4" /> New case</Button>
        </>}
      />
      <div className="mb-5 grid grid-cols-2 gap-3 lg:grid-cols-5" data-testid="case-kpis">
        <Kpi icon={Briefcase} label="Active cases" value={k?.active} hint="open or in progress" />
        <Kpi icon={UserX} label="Without owner" value={k?.unassigned} hint="pick one up" tone={k?.unassigned ? "bg-sev-medium/10 text-sev-medium" : undefined} />
        <Kpi icon={Flame} label="High / critical" value={k?.high_or_critical} hint="active, by severity" tone={k?.high_or_critical ? "bg-sev-critical/10 text-sev-critical" : undefined} />
        <Kpi icon={Bot} label="Opened automatically" value={k?.automatic} hint="active, by AI or alert status" tone="bg-violet-500/10 text-violet-500" />
        <Kpi icon={Inbox} label="New in 24 h" value={k?.opened_24h} hint="cases opened" />
      </div>

      <div className="overflow-hidden rounded-lg border bg-card">
        <div className="flex flex-col gap-2.5 border-b bg-muted/20 p-3">
          <div className="flex flex-wrap items-center gap-2">
            <div className="flex rounded-lg border bg-background p-0.5" role="group" aria-label="Status filter">
              {STATUS.map((f) => (
                <button key={f.label} type="button" aria-pressed={status === f.value} onClick={() => reset(() => setStatus(f.value))}
                  className={cn("rounded-md px-2.5 py-1 text-xs", status === f.value ? "bg-secondary font-medium text-foreground" : "text-muted-foreground hover:text-foreground")}>
                  {f.label}
                </button>
              ))}
            </div>
            <div className="relative ml-auto w-full sm:w-72">
              <Search className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-subtle" aria-hidden />
              <Input aria-label="Search cases" placeholder="Search title or INV-number" className="h-8 bg-background pl-8 text-xs" value={q} onChange={(e) => reset(() => setQ(e.target.value))} />
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Chip on={mine} onClick={() => reset(() => { setMine(!mine); setUnassigned(false) })}><UserRound className="size-3.5" /> Assigned to me</Chip>
            <Chip on={unassigned} onClick={() => reset(() => { setUnassigned(!unassigned); setMine(false) })}><UserX className="size-3.5" /> Unassigned</Chip>
            <Chip on={auto} onClick={() => reset(() => setAuto(!auto))}><Bot className="size-3.5" /> Opened automatically</Chip>
            <select aria-label="Severity" value={severity} onChange={(e) => reset(() => setSeverity(e.target.value))} className="h-7 rounded-full border bg-background px-2.5 text-xs text-muted-foreground">
              <option value="">Any severity</option>
              {["critical", "high", "medium", "low"].map((s) => <option key={s} value={s}>{s[0].toUpperCase() + s.slice(1)}</option>)}
            </select>
          </div>
        </div>
        {list.isPending ? <LoadingState /> : list.isError ? <ErrorState error={list.error} onRetry={() => void list.refetch()} /> :
          list.data.items.length === 0 ? <EmptyState title="No cases match these filters">Alerts investigated by the AI or set to “investigating” open cases automatically; you can also import recent ones or start a case by hand.</EmptyState> : (
            <>
              <div className="overflow-x-auto">
                <Table data-testid="case-queue">
                  <TableHeader><TableRow>
                    <TableHead className="pl-5">Case</TableHead><TableHead>Severity</TableHead><TableHead>Status</TableHead><TableHead>Verdict</TableHead>{slaOn && <TableHead>SLA</TableHead>}
                    <TableHead className="text-right">Alerts</TableHead><TableHead>Owner</TableHead><TableHead>Opened</TableHead>
                  </TableRow></TableHeader>
                  <TableBody>
                    {list.data.items.map((i) => {
                      const o = ORIGIN[i.origin ?? "manual"] ?? ORIGIN.manual
                      const v = i.ai_assessment ? AI_ASSESSMENT[i.ai_assessment] : undefined
                      return (
                        <TableRow key={i.id} className="group">
                          <TableCell className="relative max-w-lg py-3 pl-5">
                            <span aria-hidden className={cn("absolute inset-y-2 left-0 w-[3px] rounded-r-full", SEV_EDGE[i.severity] ?? "bg-border")} />
                            <Link href={`/investigations/${i.id}`} className="line-clamp-1 text-[13px] font-medium group-hover:text-primary hover:underline">{i.title}</Link>
                            <span className="mt-1 flex items-center gap-1.5 text-[11px] text-subtle"><span className="font-mono">{i.ref}</span><span className={cn("rounded border px-1.5 py-px text-[10px] font-medium", o.cls)}>{o.label}</span></span>
                          </TableCell>
                          <TableCell><SeverityBadge severity={i.severity} /></TableCell>
                          <TableCell><InvestigationStatusBadge status={i.status} /></TableCell>
                          <TableCell>
                            {i.verdict ? (
                              <span className="flex items-center gap-1"><VerdictBadge verdict={i.verdict} />{i.verdict_source === "ai" && <span className="rounded border border-violet-500/40 bg-violet-500/10 px-1 text-[10px] font-semibold text-violet-500" title="Concluded by the AI; awaiting analyst confirmation">by AI</span>}</span>
                            ) : v ? (
                              <span className={cn("rounded-md border px-1.5 py-0.5 text-[11px] font-medium whitespace-nowrap", v.chip)} title="AI assessment; no analyst verdict yet">AI: {v.label}</span>
                            ) : <span className="text-[11px] text-subtle">Pending</span>}
                          </TableCell>
                          {slaOn && <TableCell><SlaCell sla={i.sla} /></TableCell>}
                          <TableCell className="tabular text-right text-xs font-medium">{i.alert_count}</TableCell>
                          <TableCell className="text-xs">{i.assignee ? (
                            <span className="inline-flex items-center gap-1.5"><span className="flex size-5 items-center justify-center rounded-full bg-muted text-[9px] font-semibold">{initials(i.assignee.name)}</span>{i.assignee.name}</span>
                          ) : <span className="inline-flex items-center gap-1.5 text-muted-foreground"><UserX className="size-3.5 text-subtle" />Unassigned</span>}</TableCell>
                          <TableCell className="text-xs whitespace-nowrap text-muted-foreground" title={formatDateTime(i.created_at)}>{formatRelative(i.created_at)}</TableCell>
                        </TableRow>
                      )
                    })}
                  </TableBody>
                </Table>
              </div>
              <Pagination page={page} pageSize={PAGE_SIZE} total={list.data.total} onPage={setPage} />
            </>
          )}
      </div>
      {creating && <CreateInvestigationDialog onClose={() => setCreating(false)} />}
    </>
  )
}
