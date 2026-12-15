"use client"

/**
 * "Command center" dashboard: one dense screen for the SOC lead. Every figure comes from
 * /dashboard/summary or the incident API; a panel whose data is missing says so instead
 * of showing zeros.
 */

import { useQuery } from "@tanstack/react-query"
import Link from "next/link"
import { useId, useState, type ReactNode } from "react"
import {
  Activity, AlertOctagon, ArrowUpRight, Bot, CheckCircle2, CircleDot, Clock, Flame, Info, Search,
  ShieldAlert, ShieldCheck, Siren, Timer, type LucideIcon,
} from "lucide-react"

import { duration } from "@/components/reporting/dashboard/widgets"
import { fmt } from "@/components/reporting/dashboard/charts"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import { api } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import { formatRelative } from "@/lib/format"
import { INCIDENT_STATUSES, STATUS_LABEL, type Incident, type IncidentStatus } from "@/lib/incidents"
import { postureScore } from "@/lib/posture"
import type { DashboardSummary, Page, SocWidgets } from "@/lib/types"
import { cn } from "@/lib/utils"

// ------------------------------------------------------------------ shell

function Card({ title, hint, href, action, className, children }: {
  title: string; hint?: string; href?: string; action?: ReactNode; className?: string; children: ReactNode
}) {
  return (
    <section aria-label={title} className={cn("flex min-w-0 flex-col rounded-xl border bg-card/80 shadow-xs", className)}>
      <header className="flex items-start justify-between gap-2 px-4 pt-3.5">
        <div className="min-w-0">
          <h2 className="truncate text-[13px] font-semibold">{title}</h2>
          {hint && <p className="truncate text-[11px] text-subtle">{hint}</p>}
        </div>
        {action ?? (href && (
          <Link href={href} className="flex shrink-0 items-center gap-0.5 text-[11px] text-muted-foreground hover:text-foreground">
            View all <ArrowUpRight className="size-3" />
          </Link>
        ))}
      </header>
      <div className="flex flex-1 flex-col px-4 pt-3 pb-4">{children}</div>
    </section>
  )
}

function Empty({ children }: { children: ReactNode }) {
  return <p className="my-auto py-6 text-center text-xs text-muted-foreground">{children}</p>
}

// ------------------------------------------------------------------ posture gauge

const GRADE_TONE = {
  Excellent: "var(--color-emerald-500)",
  Good: "var(--color-cyan-500)",
  Fair: "var(--sev-medium)",
  "At risk": "var(--sev-critical)",
  "No data": "var(--muted-foreground)",
} as const

function Gauge({ score }: { score: number | null }) {
  const id = useId()
  const r = 80
  const len = Math.PI * r
  return (
    <svg viewBox="0 0 200 112" className="w-full max-w-[220px]" role="img" aria-label={score === null ? "No posture score: no data source connected" : `Posture score ${score} of 100`}>
      <defs>
        <linearGradient id={id} x1="0" x2="1" y1="0" y2="0">
          <stop offset="0" stopColor="var(--sev-critical)" />
          <stop offset="0.5" stopColor="var(--sev-medium)" />
          <stop offset="1" stopColor="var(--color-emerald-500)" />
        </linearGradient>
      </defs>
      <path d="M20,100 A80,80 0 0 1 180,100" fill="none" stroke="var(--muted)" strokeWidth="12" strokeLinecap="round" />
      {score !== null && (
        <path
          d="M20,100 A80,80 0 0 1 180,100"
          fill="none"
          stroke={`url(#${id})`}
          strokeWidth="12"
          strokeLinecap="round"
          strokeDasharray={`${(score / 100) * len} ${len}`}
          className="transition-[stroke-dasharray] duration-700"
        />
      )}
      <text x="100" y="86" textAnchor="middle" className={score === null ? "fill-subtle text-[34px] font-semibold" : "fill-foreground text-[34px] font-semibold tabular"}>{score ?? "—"}</text>
      {score !== null && <text x="138" y="86" className="fill-muted-foreground text-[11px]">/100</text>}
    </svg>
  )
}

function PostureCard({ d }: { d: DashboardSummary }) {
  const s = d.soc
  const p = postureScore(s)
  const connectors = s.integrations?.connectors.filter((c) => c.enabled) ?? []
  const healthy = connectors.filter((c) => c.health !== "error" && !c.stale).length
  const rows: [LucideIcon, string, ReactNode, string?][] = [
    [Siren, "Open incidents", s.incidents?.open ?? "—"],
    [Flame, "Critical (P1) incidents", s.incidents?.open_by_priority.P1 ?? 0, (s.incidents?.open_by_priority.P1 ?? 0) > 0 ? "text-sev-critical" : undefined],
    [Timer, "Median time to contain", duration(s.response_times?.median_contain_s)],
    [AlertOctagon, "High / critical alerts open", fmt(s.alert_workflow?.open_high_or_critical ?? 0)],
  ]
  return (
    <Card
      title="Security Posture Score"
      hint="From open work in this installation"
      className="md:col-span-3 xl:col-span-3"
      action={
        <Tooltip>
          <TooltipTrigger asChild><button type="button" aria-label="How the score is computed" className="text-subtle hover:text-foreground"><Info className="size-3.5" /></button></TooltipTrigger>
          <TooltipContent className="max-w-72 text-xs leading-snug">
            Starts at 100 and loses capped points for each open problem: P1/P2 incidents, failing or stale data sources, unhandled high/critical alerts, incidents without an owner and waiting response actions.
            {p.factors.length > 0 && <ul className="mt-1.5 space-y-0.5">{p.factors.map((f) => <li key={f.label}>−{f.points} · {f.label} ({f.count})</li>)}</ul>}
          </TooltipContent>
        </Tooltip>
      }
    >
      <div className="flex flex-col items-center">
        <Gauge score={p.score} />
        <p className="-mt-1 text-sm font-semibold" style={{ color: GRADE_TONE[p.grade] }} data-testid="posture-grade">{p.grade}</p>
        {p.score === null && (
          <p className="mt-1 text-center text-xs text-muted-foreground">
            No data source connected, so there is nothing to score yet.
          </p>
        )}
      </div>
      <dl className="mt-3 divide-y border-t text-xs">
        {rows.map(([Icon, label, value, tone]) => (
          <div key={label} className="flex items-center justify-between gap-3 py-2">
            <dt className="flex items-center gap-2 text-muted-foreground"><Icon className="size-3.5 text-subtle" aria-hidden />{label}</dt>
            <dd className={cn("tabular font-semibold", tone)}>{value}</dd>
          </div>
        ))}
      </dl>
      <p className="mt-auto flex items-center justify-between border-t pt-2 text-xs">
        <span className="text-muted-foreground">Data sources</span>
        {connectors.length ? (
          <span className={cn("flex items-center gap-1.5 font-medium", healthy === connectors.length ? "text-emerald-500" : "text-sev-medium")}>
            <span className={cn("size-1.5 rounded-full", healthy === connectors.length ? "bg-emerald-500" : "bg-sev-medium")} />
            {healthy}/{connectors.length} operational
          </span>
        ) : <span className="text-subtle">none connected</span>}
      </p>
    </Card>
  )
}

// ------------------------------------------------------------------ pipeline topology

type NodeState = "ok" | "warn" | "bad" | "idle"
interface PipeNode { id: string; x: number; y: number; label: string; value: string; state: NodeState; icon: LucideIcon; href: string }

const STATE_COLOR: Record<NodeState, string> = {
  ok: "var(--color-cyan-400)",
  warn: "var(--sev-medium)",
  bad: "var(--sev-critical)",
  idle: "var(--muted-foreground)",
}

function pipeline(s: SocWidgets): { nodes: PipeNode[]; edges: [string, string][] } {
  const f = s.triage_funnel
  const connectors = s.integrations?.connectors.filter((c) => c.enabled) ?? []
  const failing = connectors.filter((c) => c.health === "error").length
  const ti = s.threat_intel && s.threat_intel.available ? s.threat_intel : null
  const p1 = s.incidents?.open_by_priority.P1 ?? 0
  const waiting = (s.response?.awaiting_approval ?? 0) + (s.response?.ready_to_execute ?? 0)
  const n = (v: number | undefined) => (v == null ? "—" : fmt(v))
  const nodes: PipeNode[] = [
    { id: "src", x: 50, y: 120, label: "Data sources", value: `${connectors.length}`, state: !connectors.length ? "idle" : failing ? "bad" : "ok", icon: Activity, href: "/integrations/siem" },
    { id: "ti", x: 175, y: 40, label: "Threat intel", value: ti ? fmt(ti.indicators) : "—", state: ti ? "ok" : "idle", icon: ShieldCheck, href: "/integrations/threat-intel" },
    { id: "alerts", x: 175, y: 120, label: "Alerts", value: n(f?.received), state: f?.received ? "ok" : "idle", icon: AlertOctagon, href: "/alerts" },
    { id: "ai", x: 305, y: 75, label: "AI triage", value: n(f?.ai_analysed), state: f?.ai_analysed ? "ok" : "idle", icon: Bot, href: "/triage" },
    { id: "handled", x: 305, y: 200, label: "Handled", value: n(f?.handled), state: f?.handled ? "ok" : "idle", icon: CheckCircle2, href: "/alerts" },
    { id: "inv", x: 435, y: 75, label: "Investigations", value: n(f?.investigated), state: f?.investigated ? "ok" : "idle", icon: Search, href: "/investigations" },
    { id: "inc", x: 545, y: 115, label: "Incidents", value: n(s.incidents?.open), state: p1 ? "bad" : s.incidents?.open ? "warn" : "ok", icon: Siren, href: "/incidents" },
    { id: "resp", x: 545, y: 222, label: "Response", value: n(s.response?.executed), state: waiting ? "warn" : "ok", icon: ShieldAlert, href: "/automation/actions" },
  ]
  return {
    nodes,
    edges: [["src", "alerts"], ["ti", "ai"], ["alerts", "ai"], ["alerts", "handled"], ["ai", "inv"], ["inv", "inc"], ["ai", "inc"], ["inc", "resp"]],
  }
}

function Topology({ s }: { s: SocWidgets }) {
  const { nodes, edges } = pipeline(s)
  const at = Object.fromEntries(nodes.map((n) => [n.id, n]))
  return (
    <svg viewBox="0 0 600 270" className="h-auto w-full" role="img" aria-label="Detection pipeline">
      <defs>
        <pattern id="cc-grid" width="20" height="20" patternUnits="userSpaceOnUse">
          <path d="M20 0H0V20" fill="none" stroke="var(--border)" strokeWidth="0.5" />
        </pattern>
      </defs>
      <rect width="600" height="270" fill="url(#cc-grid)" opacity="0.6" />
      {edges.map(([a, b]) => {
        const A = at[a], B = at[b]
        const mx = (A.x + B.x) / 2
        const d = `M${A.x},${A.y} C${mx},${A.y} ${mx},${B.y} ${B.x},${B.y}`
        const color = STATE_COLOR[B.state === "bad" || A.state === "bad" ? "bad" : B.state === "idle" || A.state === "idle" ? "idle" : "ok"]
        return (
          <g key={`${a}-${b}`}>
            <path d={d} fill="none" stroke={color} strokeOpacity="0.25" strokeWidth="2" />
            <path d={d} fill="none" stroke={color} strokeWidth="2" strokeDasharray="4 10" className="cc-flow" />
          </g>
        )
      })}
      {nodes.map((n) => (
        <Link key={n.id} href={n.href}>
          <g className="cursor-pointer" transform={`translate(${n.x},${n.y})`}>
            <title>{`${n.label}: ${n.value}`}</title>
            <circle r="17" fill="var(--card)" stroke={STATE_COLOR[n.state]} strokeWidth="1.5" />
            <circle r="22" fill="none" stroke={STATE_COLOR[n.state]} strokeOpacity="0.15" strokeWidth="6" />
            <foreignObject x="-8" y="-8" width="16" height="16">
              <n.icon className="size-4" style={{ color: STATE_COLOR[n.state] }} aria-hidden />
            </foreignObject>
            <text y="36" textAnchor="middle" className="fill-muted-foreground" fontSize="10">{n.label}</text>
            <text y="-27" textAnchor="middle" className="fill-foreground tabular" fontSize="11" fontWeight="600">{n.value}</text>
          </g>
        </Link>
      ))}
    </svg>
  )
}

function KpiStrip({ d }: { d: DashboardSummary }) {
  const s = d.soc
  const tiles: [LucideIcon, string, ReactNode, string, string?][] = [
    [CircleDot, "Open incidents", s.incidents?.open ?? "—", "currently active", undefined],
    [Flame, "Critical incidents", s.incidents?.open_by_priority.P1 ?? 0, "need a decision now", (s.incidents?.open_by_priority.P1 ?? 0) > 0 ? "text-sev-critical" : undefined],
    [CheckCircle2, "Closed", s.incidents?.closed ?? "—", `in ${d.range.label}`, "text-emerald-500"],
    [Clock, "Time to acknowledge", duration(s.response_times?.median_acknowledge_s), "median", undefined],
  ]
  return (
    <div className="grid grid-cols-2 border-t md:grid-cols-4">
      {tiles.map(([Icon, label, value, foot, tone], i) => (
        <div key={label} className={cn("px-4 py-3", i > 0 && "md:border-l", i % 2 === 1 && "border-l", i >= 2 && "border-t md:border-t-0")}>
          <p className="flex items-center gap-1.5 text-[11px] text-muted-foreground"><Icon className={cn("size-3.5", tone ?? "text-cyan-500")} aria-hidden />{label}</p>
          <p className={cn("mt-1.5 text-2xl font-semibold tracking-tight tabular", tone)}>{value}</p>
          <p className="text-[11px] text-subtle">{foot}</p>
        </div>
      ))}
    </div>
  )
}

// ------------------------------------------------------------------ incident lifecycle

const STAGE_ICON: Record<IncidentStatus, LucideIcon> = {
  new: Siren, acknowledged: Search, containment: ShieldAlert, eradication: Flame, recovery: Activity, closed: CheckCircle2,
}

function Lifecycle({ enabled }: { enabled: boolean }) {
  const q = useQuery({
    queryKey: ["incidents", "stats"],
    queryFn: () => api<{ open: number; by_status: Record<string, number> }>("/incidents/stats"),
    enabled,
    refetchInterval: 30_000,
  })
  if (!enabled) return <Empty>Incidents are not part of your role.</Empty>
  const by = q.data?.by_status ?? {}
  return (
    <ol className="relative space-y-1">
      <span aria-hidden className="absolute top-4 bottom-4 left-[15px] w-px bg-border" />
      {INCIDENT_STATUSES.map((st) => {
        const Icon = STAGE_ICON[st]
        const count = by[st] ?? 0
        const live = st !== "closed" && count > 0
        return (
          <li key={st}>
            <Link href={`/incidents?status=${st}`} className="relative flex items-center gap-3 rounded-md px-1 py-1.5 hover:bg-muted/60">
              <span className={cn("z-10 flex size-[30px] shrink-0 items-center justify-center rounded-full border bg-card", live && "border-cyan-500/50 text-cyan-500", st === "closed" && count > 0 && "border-emerald-500/50 text-emerald-500")}>
                <Icon className="size-3.5" aria-hidden />
              </span>
              <span className="flex-1 text-xs">{STATUS_LABEL[st]}</span>
              <span className={cn("rounded-md border px-2 py-0.5 text-[11px] font-semibold tabular", live ? "border-cyan-500/30 bg-cyan-500/10 text-cyan-600 dark:text-cyan-400" : "text-muted-foreground")}>
                {q.isPending ? "…" : count}
              </span>
            </Link>
          </li>
        )
      })}
    </ol>
  )
}

// ------------------------------------------------------------------ AI + ATT&CK

function AiCard({ s }: { s: SocWidgets }) {
  const inv = s.investigations
  const ai = s.ai
  const verdicts = Object.entries(inv?.verdicts ?? {}).sort((a, b) => b[1] - a[1])
  const top = s.mitre?.top.slice(0, 4) ?? []
  const max = Math.max(1, ...top.map((t) => t.alerts))
  return (
    <Card title="AI Investigation" hint={ai?.provider ? `${ai.provider.name} · ${ai.provider.model}` : "No AI provider configured"} href="/investigations">
      {inv ? (
        <div className="grid grid-cols-2 gap-2">
          <div className="rounded-lg border bg-muted/30 px-3 py-2"><p className="text-[11px] text-muted-foreground">Open</p><p className="text-xl font-semibold tabular">{inv.open}</p></div>
          <div className="rounded-lg border bg-muted/30 px-3 py-2"><p className="text-[11px] text-muted-foreground">Concluded</p><p className="text-xl font-semibold tabular">{inv.concluded}</p></div>
        </div>
      ) : <Empty>Investigations are not part of your role.</Empty>}
      {verdicts.length > 0 && (
        <p className="mt-2 text-[11px] text-muted-foreground">{verdicts.map(([k, v]) => `${v} ${k.replace(/_/g, " ")}`).join(" · ")}</p>
      )}
      <p className="mt-4 mb-1.5 text-[11px] font-medium text-muted-foreground">Top ATT&amp;CK techniques</p>
      {top.length ? (
        <ul className="space-y-1.5">
          {top.map((t) => (
            <li key={t.id} className="text-xs">
              <div className="flex justify-between gap-2"><span className="truncate"><span className="font-mono text-subtle">{t.id}</span> {t.name}</span><span className="tabular text-muted-foreground">{fmt(t.alerts)}</span></div>
              <div className="mt-0.5 h-1 rounded-full bg-muted"><div className="h-1 rounded-full bg-gradient-to-r from-cyan-500 to-indigo-500" style={{ width: `${(t.alerts / max) * 100}%` }} /></div>
            </li>
          ))}
        </ul>
      ) : <p className="text-xs text-subtle">No technique mapped in this period.</p>}
    </Card>
  )
}

// ------------------------------------------------------------------ recent incidents

const PRIORITY_TONE: Record<string, string> = {
  P1: "border-sev-critical/40 bg-sev-critical/10 text-sev-critical",
  P2: "border-sev-high/40 bg-sev-high/10 text-sev-high",
  P3: "border-sev-medium/40 bg-sev-medium/10 text-sev-medium",
  P4: "border-border text-muted-foreground",
}

function RecentIncidents({ enabled }: { enabled: boolean }) {
  const q = useQuery({
    queryKey: ["incidents", "dashboard-recent"],
    queryFn: () => api<Page<Incident>>("/incidents", { query: { page: 1, page_size: 6 } }),
    enabled,
    refetchInterval: 30_000,
  })
  if (!enabled) return <Empty>Incidents are not part of your role.</Empty>
  if (q.isPending) return <Empty>Loading…</Empty>
  const items = q.data?.items ?? []
  if (!items.length) return <Empty>No incident has been opened yet.</Empty>
  return (
    <div className="-mx-4 overflow-x-auto">
      <table className="w-full text-xs">
        <thead>
          <tr className="border-b text-left text-[11px] text-subtle">
            <th className="px-4 py-1.5 font-medium">Assigned to</th>
            <th className="py-1.5 font-medium">Incident</th>
            <th className="py-1.5 font-medium">Title</th>
            <th className="py-1.5 font-medium">Priority</th>
            <th className="py-1.5 font-medium">Status</th>
            <th className="px-4 py-1.5 text-right font-medium">Detected</th>
          </tr>
        </thead>
        <tbody>
          {items.map((i) => {
            const who = i.assignee?.name
            return (
              <tr key={i.id} className="border-b last:border-0 hover:bg-muted/40">
                <td className="px-4 py-2">
                  {who ? (
                    <span className="flex items-center gap-2">
                      <span className="flex size-6 items-center justify-center rounded-full bg-gradient-to-br from-cyan-500/30 to-indigo-500/30 text-[10px] font-semibold">{who.slice(0, 1).toUpperCase()}</span>
                      <span className="max-w-28 truncate">{who}</span>
                    </span>
                  ) : <span className="text-sev-medium">Unassigned</span>}
                </td>
                <td className="py-2 font-mono"><Link href={`/incidents/${i.id}`} className="text-primary hover:underline">{i.ref}</Link></td>
                <td className="max-w-56 truncate py-2" title={i.title}>{i.title}</td>
                <td className="py-2"><span className={cn("rounded border px-1.5 py-px text-[10px] font-semibold", PRIORITY_TONE[i.priority])}>{i.priority}</span></td>
                <td className="py-2 text-muted-foreground">{STATUS_LABEL[i.status]}</td>
                <td className="px-4 py-2 text-right text-subtle">{formatRelative(i.detected_at)}</td>
              </tr>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}

// ------------------------------------------------------------------ alert volume trend

function TrendChart({ s }: { s: SocWidgets }) {
  const id = useId()
  const [hover, setHover] = useState<number | null>(null)
  const t = s.alert_trend
  if (!t || !t.series.length) return <Empty>No alert in this period.</Empty>
  const W = 320, H = 150, P = 6
  const tot = t.series.map((r) => r.total)
  const hi = t.series.map((r) => Number(r.critical ?? 0) + Number(r.high ?? 0))
  const max = Math.max(1, ...tot)
  const x = (i: number) => P + (i * (W - 2 * P)) / Math.max(1, t.series.length - 1)
  const y = (v: number) => H - P - (v / max) * (H - 2 * P)
  const line = (vals: number[]) => vals.map((v, i) => `${i ? "L" : "M"}${x(i).toFixed(1)},${y(v).toFixed(1)}`).join("")
  const h = hover != null ? t.series[hover] : null
  return (
    <div>
      <div className="mb-2 flex items-center gap-3 text-[11px] text-muted-foreground">
        <span className="flex items-center gap-1"><span className="size-2 rounded-full bg-cyan-500" />All alerts</span>
        <span className="flex items-center gap-1"><span className="size-2 rounded-full bg-sev-critical" />High + critical</span>
        <span className="ml-auto tabular">{fmt(t.total)} total</span>
      </div>
      <div className="relative">
        <svg viewBox={`0 0 ${W} ${H}`} className="h-40 w-full" preserveAspectRatio="none" onMouseLeave={() => setHover(null)}
          onMouseMove={(e) => {
            const r = e.currentTarget.getBoundingClientRect()
            setHover(Math.round(((e.clientX - r.left) / r.width) * (t.series.length - 1)))
          }}>
          <defs>
            <linearGradient id={id} x1="0" x2="0" y1="0" y2="1">
              <stop offset="0" stopColor="var(--color-cyan-500)" stopOpacity="0.35" />
              <stop offset="1" stopColor="var(--color-cyan-500)" stopOpacity="0" />
            </linearGradient>
          </defs>
          {[0.25, 0.5, 0.75].map((g) => <line key={g} x1={0} x2={W} y1={H * g} y2={H * g} stroke="var(--border)" strokeDasharray="2 4" vectorEffect="non-scaling-stroke" />)}
          <path d={`${line(tot)}L${x(tot.length - 1)},${H}L${x(0)},${H}Z`} fill={`url(#${id})`} />
          <path d={line(tot)} fill="none" stroke="var(--color-cyan-500)" strokeWidth="2" vectorEffect="non-scaling-stroke" />
          <path d={line(hi)} fill="none" stroke="var(--sev-critical)" strokeWidth="1.5" strokeDasharray="4 3" vectorEffect="non-scaling-stroke" />
          {hover != null && <line x1={x(hover)} x2={x(hover)} y1={0} y2={H} stroke="var(--muted-foreground)" strokeOpacity="0.4" vectorEffect="non-scaling-stroke" />}
        </svg>
        {h && (
          <div className="pointer-events-none absolute top-1 rounded-md border bg-popover px-2 py-1 text-[11px] shadow-md" style={{ left: `min(calc(${(x(hover!) / W) * 100}% + 8px), calc(100% - 9rem))` }}>
            <p className="text-subtle">{new Date(h.t).toLocaleString(undefined, t.bucket === "hour" ? { hour: "2-digit", minute: "2-digit", day: "numeric", month: "short" } : { day: "numeric", month: "short" })}</p>
            <p className="tabular"><b>{fmt(h.total)}</b> alerts · <span className="text-sev-critical">{fmt(Number(h.critical ?? 0) + Number(h.high ?? 0))}</span> high+</p>
          </div>
        )}
      </div>
      {t.previous != null && (
        <p className="mt-2 text-[11px] text-subtle">
          Previous period: {fmt(t.previous)}{t.previous > 0 && ` (${t.total >= t.previous ? "+" : ""}${Math.round(((t.total - t.previous) / t.previous) * 100)}%)`}
        </p>
      )}
    </div>
  )
}

// ------------------------------------------------------------------ page

export function CommandCenter({ d }: { d: DashboardSummary }) {
  const { can } = useAuth()
  const s = d.soc
  const incidents = can("incidents.read")
  return (
    <div className="grid grid-cols-1 gap-4 md:grid-cols-6 xl:grid-cols-12">
      <PostureCard d={d} />
      <Card title="Detection Pipeline" hint="From data sources to response, live counts" className="md:col-span-6 xl:col-span-6 [&>div]:px-0 [&>div]:pb-0" action={
        <span className="flex items-center gap-3 text-[11px] text-muted-foreground">
          <span className="flex items-center gap-1"><span className="size-1.5 rounded-full bg-cyan-400" />Normal</span>
          <span className="flex items-center gap-1"><span className="size-1.5 rounded-full bg-sev-medium" />Attention</span>
          <span className="flex items-center gap-1"><span className="size-1.5 rounded-full bg-sev-critical" />Action</span>
        </span>
      }>
        <div className="px-3"><Topology s={s} /></div>
        <KpiStrip d={d} />
      </Card>
      <Card title="Incident Lifecycle" hint="Incidents per stage, right now" href="/incidents" className="md:col-span-3 xl:col-span-3">
        <Lifecycle enabled={incidents} />
      </Card>

      <div className="md:col-span-3 xl:col-span-3 [&>section]:h-full"><AiCard s={s} /></div>
      <Card title="Recent Incidents" hint="Newest first" href="/incidents" className="md:col-span-6 xl:col-span-6">
        <RecentIncidents enabled={incidents} />
      </Card>
      <Card title="Alert Volume Trend" hint={`${d.range.label} · per ${s.alert_trend?.bucket ?? "day"}`} href="/alerts" className="md:col-span-3 xl:col-span-3">
        <TrendChart s={s} />
      </Card>
    </div>
  )
}

