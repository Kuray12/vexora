"use client"

import Link from "next/link"
import type { ReactNode } from "react"
import {
  Activity, AlertTriangle, ArrowDownRight, ArrowUpRight, Bot, Cable, Clock3, Crosshair, Filter, Gauge, Hourglass, KeyRound,
  ListChecks, type LucideIcon, Microscope, Radar, ScrollText, ShieldAlert, ShieldCheck, Siren, Target, Zap,
} from "lucide-react"

import { actionLabel, OutcomeBadge } from "@/components/admin/audit/audit-labels"
import { VendorLogo } from "@/components/integrations/vendor-logo"
import { Badge } from "@/components/ui/badge"
import { formatDateTime, formatRelative } from "@/lib/format"
import type { DashboardSummary, SocWidgets } from "@/lib/types"

import { fmt, Funnel, RankedBars, SegmentedBar, SeverityColumns, SeverityLegend, Sparkline } from "./charts"

export type Size = "s" | "m" | "l"
export interface LayoutItem { id: string; size: Size }

export interface WidgetDef {
  id: string
  title: string
  icon: LucideIcon
  /** Plain-language meaning, for readers outside the security team. */
  explain: string
  hint: string | ((d: DashboardSummary) => string)
  defaultSize: Size
  link?: { href: string; label: string }
  available: (d: DashboardSummary) => boolean
  render: (d: DashboardSummary, size: Size) => ReactNode
}

// ------------------------------------------------------------------ small parts

function Big({ value, unit, sub }: { value: ReactNode; unit?: string; sub?: ReactNode }) {
  return (
    <div>
      <p className="text-[28px] leading-none font-semibold tracking-tight">{value}{unit && <span className="ml-1 text-sm font-normal text-muted-foreground">{unit}</span>}</p>
      {sub && <p className="mt-1.5 text-xs text-muted-foreground">{sub}</p>}
    </div>
  )
}

function Facts({ rows }: { rows: [ReactNode, ReactNode, ("warn" | "bad" | "ok")?][] }) {
  const tone = { warn: "text-sev-medium", bad: "text-sev-critical", ok: "text-sev-low" }
  return (
    <dl className="mt-3 divide-y border-t text-xs">
      {rows.map(([k, v, t], i) => (
        <div key={i} className="flex items-baseline justify-between gap-3 py-1.5">
          <dt className="text-muted-foreground">{k}</dt>
          <dd className={`tabular font-medium ${t ? tone[t] : ""}`}>{v}</dd>
        </div>
      ))}
    </dl>
  )
}

function Missing({ children }: { children: ReactNode }) {
  return <p className="text-xs text-muted-foreground">{children}</p>
}

export function duration(s: number | null | undefined): string {
  if (s == null) return "—"
  if (s < 3600) return `${Math.max(1, Math.round(s / 60))}m`
  if (s < 86_400) return `${(s / 3600).toFixed(s < 36_000 ? 1 : 0)}h`
  return `${(s / 86_400).toFixed(1)}d`
}

function age(iso: string): string {
  return duration((Date.now() - new Date(iso).getTime()) / 1000)
}

/** "last 7 days", or the custom dates. */
const isCustom = (d: DashboardSummary) => d.range.label.includes(" - ")
/** Custom ranges in the viewer's own time zone (the server formats in UTC). */
const customSpan = (d: DashboardSummary) => {
  const day = (iso: string) => new Date(iso).toLocaleDateString(undefined, { day: "numeric", month: "short" })
  return `${day(d.range.start)} – ${day(d.range.end)}`
}
/** "last 7 days", or "5 Nov – 25 Nov" for a custom range. */
export const inRange = (d: DashboardSummary) => (isCustom(d) ? customSpan(d) : `last ${d.range.label}`)
const short = (d: DashboardSummary) => (isCustom(d) ? customSpan(d) : d.range.label.replace(" hours", " h").replace(" days", " d"))

const sum = (o: Record<string, number> | undefined) => Object.values(o ?? {}).reduce((a, b) => a + b, 0)
const soc = (d: DashboardSummary): SocWidgets => d.soc ?? {}

// ------------------------------------------------------------------ status + KPI tiles

type Level = "clear" | "attention" | "action"
interface Reason { text: string; href: string; level: Exclude<Level, "clear"> }

/** One plain-language verdict for the whole installation, with the reasons behind it. */
export function securityStatus(d: DashboardSummary): { level: Level; reasons: Reason[] } {
  const s = soc(d)
  const r: Reason[] = []
  const p1 = s.incidents?.open_by_priority.P1 ?? 0
  if (p1) r.push({ text: `${p1} critical (P1) incident${p1 > 1 ? "s" : ""} open`, href: "/incidents", level: "action" })
  const broken = s.integrations?.connectors.filter((c) => c.enabled && c.health === "error").length ?? 0
  if (broken) r.push({ text: `${broken} data source${broken > 1 ? "s" : ""} failing`, href: "/integrations/siem", level: "action" })
  const hi = s.alert_workflow?.open_high_or_critical ?? 0
  if (hi) r.push({ text: `${fmt(hi)} high / critical alert${hi > 1 ? "s" : ""} not yet handled`, href: "/alerts?status=new&severity=high", level: hi >= 25 ? "action" : "attention" })
  const waiting = (s.response?.awaiting_approval ?? 0) + (s.response?.ready_to_execute ?? 0)
  if (waiting) r.push({ text: `${waiting} response action${waiting > 1 ? "s" : ""} waiting`, href: "/automation/approvals", level: "attention" })
  const orphan = s.incidents?.unassigned ?? 0
  if (orphan) r.push({ text: `${orphan} incident${orphan > 1 ? "s" : ""} without an owner`, href: "/incidents", level: "attention" })
  const stale = s.integrations?.connectors.filter((c) => c.stale).length ?? 0
  if (stale) r.push({ text: `${stale} data source${stale > 1 ? "s" : ""} not synced recently`, href: "/integrations/siem", level: "attention" })
  const v = s.vulnerabilities
  if (v && v.available && v.kev_cves) r.push({ text: `${v.kev_cves} known-exploited vulnerabilit${v.kev_cves > 1 ? "ies" : "y"} on your assets`, href: "/vulnerabilities", level: "attention" })
  const level: Level = r.some((x) => x.level === "action") ? "action" : r.length ? "attention" : "clear"
  return { level, reasons: r.sort((a, b) => (a.level === b.level ? 0 : a.level === "action" ? -1 : 1)) }
}

const LEVEL = {
  clear: { icon: ShieldCheck, title: "All clear", text: "Nothing needs a decision right now. Alerts are being handled and every data source is reporting.", tone: "text-emerald-500", bar: "bg-emerald-500", wash: "from-emerald-500/10" },
  attention: { icon: AlertTriangle, title: "Needs attention", text: "No emergency, but some work is waiting for the security team.", tone: "text-sev-medium", bar: "bg-sev-medium", wash: "from-sev-medium/10" },
  action: { icon: ShieldAlert, title: "Action required", text: "Something important needs a decision from the security team now.", tone: "text-sev-critical", bar: "bg-sev-critical", wash: "from-sev-critical/10" },
} as const

export function StatusBanner({ d }: { d: DashboardSummary }) {
  if (!Object.keys(soc(d)).length) return null
  const { level, reasons } = securityStatus(d)
  const L = LEVEL[level]
  return (
    <section aria-label="Security status" data-testid="security-status" className={`relative overflow-hidden rounded-xl border bg-gradient-to-r ${L.wash} to-transparent to-60% bg-card`}>
      <span className={`absolute inset-y-0 left-0 w-1 ${L.bar}`} aria-hidden />
      <div className="flex flex-wrap items-center gap-x-6 gap-y-3 py-4 pr-5 pl-6">
        <div className="flex min-w-64 flex-1 items-center gap-3">
          <span className={`flex size-10 shrink-0 items-center justify-center rounded-full border bg-background ${L.tone}`}><L.icon className="size-5" aria-hidden /></span>
          <div>
            <p className="text-[11px] font-semibold tracking-wider text-subtle uppercase">Security status</p>
            <p className={`text-lg leading-tight font-semibold ${L.tone}`}>{L.title}</p>
            <p className="text-xs text-muted-foreground">{L.text}</p>
          </div>
        </div>
        {reasons.length > 0 && (
          <ul className="flex flex-wrap gap-2" aria-label="Why">
            {reasons.slice(0, 5).map((x) => (
              <li key={x.text}>
                <Link href={x.href} className="inline-flex items-center gap-1.5 rounded-full border bg-background px-2.5 py-1 text-xs hover:bg-muted">
                  {x.level === "action" ? <ShieldAlert className="size-3.5 text-sev-critical" aria-label="Action" /> : <AlertTriangle className="size-3.5 text-sev-medium" aria-label="Attention" />}
                  {x.text}
                </Link>
              </li>
            ))}
          </ul>
        )}
      </div>
    </section>
  )
}

function Trend({ now, before, upIsBad = true }: { now: number; before: number | null; upIsBad?: boolean }) {
  if (before === null) return <span className="text-[11px] text-subtle">previous period beyond retention</span>
  if (!before) return <span className="text-[11px] text-subtle">{now ? "none in the previous period" : "same as the previous period"}</span>
  const pct = Math.round(((now - before) / before) * 100)
  if (pct === 0) return <span className="text-[11px] text-subtle">same as the previous period</span>
  const bad = pct > 0 === upIsBad
  const Arrow = pct > 0 ? ArrowUpRight : ArrowDownRight
  return (
    <span className="inline-flex items-center gap-1 text-[11px]">
      <span className={`inline-flex items-center gap-0.5 rounded px-1 py-px font-semibold ${bad ? "bg-sev-high/10 text-sev-high" : "bg-emerald-500/10 text-emerald-500"}`}><Arrow className="size-3" aria-hidden />{Math.abs(pct)}%</span>
      <span className="text-subtle">vs previous period</span>
    </span>
  )
}

function Tile({ icon: Icon, label, value, tone, foot, caption, href, spark }: {
  icon: LucideIcon; label: string; value: ReactNode; tone?: string; foot?: ReactNode; caption: string; href?: string; spark?: ReactNode
}) {
  const body = (
    <>
      <div className="flex items-center gap-2">
        <span className="flex size-7 items-center justify-center rounded-md bg-primary/10 text-primary"><Icon className="size-3.5" aria-hidden /></span>
        <p className="text-xs font-medium text-muted-foreground">{label}</p>
      </div>
      <div className="mt-3 flex items-end justify-between gap-3">
        <p className={`text-[30px] leading-none font-semibold tracking-tight tabular ${tone ?? ""}`}>{value}</p>
        {spark}
      </div>
      <div className="mt-2 min-h-4">{foot}</div>
      <p className="mt-2 border-t pt-2 text-[11px] leading-snug text-subtle">{caption}</p>
    </>
  )
  const cls = "flex flex-col rounded-lg border bg-background/60 p-4 transition-colors"
  return href ? <Link href={href} className={`${cls} hover:border-primary/40 hover:bg-muted/40`}>{body}</Link> : <div className={cls}>{body}</div>
}

function Kpis({ d }: { d: DashboardSummary }) {
  const s = soc(d)
  const tiles: ReactNode[] = []
  if (s.alert_trend) {
    const t = s.alert_trend
    tiles.push(<Tile key="a" icon={Activity} label={`Alerts · ${inRange(d)}`} value={fmt(t.total)} href="/alerts"
      spark={<Sparkline values={t.series.map((x) => x.total)} label={`Alerts per ${t.bucket}, ${inRange(d)}`} width={96} height={30} />}
      foot={<Trend now={t.total} before={t.previous} />} caption="Security events your tools reported. Volume alone is not risk; see what still needs handling." />)
  }
  if (s.alert_workflow) {
    const n = s.alert_workflow.open_high_or_critical
    tiles.push(<Tile key="b" icon={Siren} label="Serious alerts waiting" value={fmt(n)} tone={n ? "text-sev-critical" : "text-emerald-500"} href="/alerts?status=new&severity=high"
      foot={<span className="text-[11px] text-subtle">{n ? "high or critical, not yet looked at" : "every serious alert has been looked at"}</span>}
      caption="The most important number: serious alerts nobody has reviewed yet." />)
  }
  if (s.incidents) {
    const i = s.incidents, p1 = i.open_by_priority.P1 ?? 0
    tiles.push(<Tile key="c" icon={ShieldAlert} label="Open incidents" value={i.open} tone={p1 ? "text-sev-critical" : undefined} href="/incidents"
      foot={<span className="text-[11px] text-subtle">{p1 ? <><b className="text-sev-critical">{p1} critical (P1)</b> · </> : ""}{i.unassigned ? `${i.unassigned} without owner` : "all have an owner"}</span>}
      caption="Confirmed security problems being worked on until they are closed." />)
  }
  if (s.response_times) {
    const r = s.response_times
    tiles.push(<Tile key="d" icon={Clock3} label="Time to respond" value={duration(r.median_acknowledge_s)} href="/incidents"
      foot={<span className="text-[11px] text-subtle">{r.median_contain_s != null ? `contained in ${duration(r.median_contain_s)} (median)` : `median over ${r.incidents} incident${r.incidents === 1 ? "" : "s"}`}</span>}
      caption="How long it typically takes from detection until someone picks the incident up." />)
  }
  if (s.response) {
    const w = s.response.awaiting_approval + s.response.ready_to_execute
    tiles.push(<Tile key="e" icon={Hourglass} label="Actions waiting" value={w} tone={w ? "text-sev-medium" : undefined} href="/automation/approvals"
      foot={<span className="text-[11px] text-subtle">{w ? `${s.response.awaiting_approval} approval · ${s.response.ready_to_execute} execution` : "nothing waiting for approval"}</span>}
      caption="Containment steps (isolate a host, block an IP) that need a human approval." />)
  }
  if (!tiles.length) return <Missing>No SOC data you are allowed to see yet.</Missing>
  return <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-[repeat(auto-fit,minmax(200px,1fr))]">{tiles}</div>
}

// ------------------------------------------------------------------ registry

export const WIDGETS: WidgetDef[] = [
  {
    id: "posture", title: "At a glance", icon: Gauge, hint: "The numbers that matter most, in plain words", defaultSize: "l",
    explain: "Five headline numbers. Green means fine, amber means work is waiting, red means something serious needs attention.",
    available: (d) => Object.keys(soc(d)).length > 0, render: (d) => <Kpis d={d} />,
  },
  {
    id: "alert_trend", title: "Alert volume", icon: Radar, explain: "How many alerts arrived over time, coloured by severity. Spikes are worth a look; a steady level is normal.",
      hint: (d) => `Per ${d.range.bucket} by severity · ${inRange(d)}`, defaultSize: "l",
    link: { href: "/alerts", label: "Alerts" },
    available: (d) => !!soc(d).alert_trend,
    render: (d) => {
      const t = soc(d).alert_trend!
      return (
        <>
          <div className="mb-2 flex justify-end"><SeverityLegend /></div>
          <SeverityColumns days={t.series} bucket={t.bucket} />
          <details className="mt-2 text-xs"><summary className="cursor-pointer text-subtle">View as table</summary>
            <table className="mt-2 w-full text-left tabular"><thead className="text-subtle"><tr><th className="font-normal">{t.bucket === "hour" ? "Hour" : "Day"}</th>{["critical", "high", "medium", "low", "informational"].map((s) => <th key={s} className="text-right font-normal">{s.slice(0, 4)}</th>)}</tr></thead>
              <tbody>{t.series.map((r) => <tr key={r.t} className="border-t"><td>{t.bucket === "hour" ? formatDateTime(r.t) : r.t.slice(0, 10)}</td>{["critical", "high", "medium", "low", "informational"].map((s) => <td key={s} className="text-right">{Number(r[s]) || 0}</td>)}</tr>)}</tbody></table>
          </details>
        </>
      )
    },
  },
  {
    id: "triage_funnel", title: "Triage funnel", icon: Filter, explain: "Of all alerts received, how many the AI analysed and how many people handled, investigated or turned into incidents.",
      hint: (d) => `What happened to the alerts · ${inRange(d)}`, defaultSize: "m",
    available: (d) => !!soc(d).triage_funnel,
    render: (d) => {
      const f = soc(d).triage_funnel!
      return <Funnel stages={[
        { label: "Received", value: f.received }, { label: "Analysed by AI", value: f.ai_analysed },
        { label: "Handled by analysts", value: f.handled }, { label: "In investigations", value: f.investigated },
        { label: "In incidents", value: f.in_incidents },
      ]} />
    },
  },
  {
    id: "response_times", title: "Incident response", icon: Siren, explain: "Incidents that have been open the longest. Old incidents without an owner are the first to chase.",
      hint: "Oldest open incidents", defaultSize: "m",
    link: { href: "/incidents", label: "Incidents" },
    available: (d) => !!soc(d).response_times,
    render: (d) => {
      const r = soc(d).response_times!
      return r.oldest_open.length === 0 ? <Missing>No open incidents.</Missing> : (
        <ul className="divide-y text-xs">
          {r.oldest_open.map((i) => (
            <li key={i.id} className="flex items-center gap-3 py-2">
              <span className="w-8 font-mono text-[11px] text-subtle">{i.priority}</span>
              <Link href={`/incidents/${i.id}`} className="min-w-0 flex-1 truncate hover:underline"><span className="font-mono text-subtle">{i.ref}</span> {i.title}</Link>
              {!i.assigned && <Badge variant="warning">no owner</Badge>}
              <span className="w-12 text-right tabular text-muted-foreground" title="open for">{age(i.opened)}</span>
            </li>
          ))}
        </ul>
      )
    },
  },
  {
    id: "incidents", title: "Open incidents by priority", icon: ShieldAlert, explain: "Open incidents by urgency: P1 is the most urgent, P4 the least.",
      hint: "Incidents not yet closed", defaultSize: "s",
    link: { href: "/incidents", label: "Incidents" },
    available: (d) => !!soc(d).incidents,
    render: (d) => {
      const i = soc(d).incidents!
      const p = i.open_by_priority
      return (
        <>
          <SegmentedBar parts={[
            { key: "P1", label: "P1", value: p.P1 ?? 0, color: "var(--sev-ramp-4)" },
            { key: "P2", label: "P2", value: p.P2 ?? 0, color: "var(--sev-ramp-3)" },
            { key: "P3", label: "P3", value: p.P3 ?? 0, color: "var(--sev-ramp-2)" },
            { key: "P4", label: "P4", value: p.P4 ?? 0, color: "var(--sev-ramp-1)" },
          ]} />
          <Facts rows={[["Without owner", i.unassigned, i.unassigned ? "warn" : undefined], [`Opened / closed · ${short(d)}`, `${i.opened} / ${i.closed}`]]} />
        </>
      )
    },
  },
  {
    id: "top_assets", title: "Most alerted assets", icon: Target, explain: "The computers and servers that raised the most alerts. The darker part is serious alerts.",
      hint: (d) => `${inRange(d)} · dark part = high / critical`, defaultSize: "s",
    available: (d) => !!soc(d).top_assets,
    render: (d) => {
      const a = soc(d).top_assets!.assets
      return a.length ? <RankedBars valueLabel="alerts" shareLabel="high / critical" rows={a.map((x) => ({ key: x.host, label: <Link href={`/alerts?asset=${encodeURIComponent(x.host)}`} className="font-mono hover:underline">{x.host}</Link>, value: x.alerts, share: x.high }))} /> : <Missing>No alerts with an asset in 7 days.</Missing>
    },
  },
  {
    id: "mitre", title: "ATT&CK techniques seen", icon: Crosshair, explain: "Attacker techniques (MITRE ATT&CK) seen in your alerts, the industry's common catalogue of attack methods.",
      hint: (d) => `Alerts per technique · ${inRange(d)}`, defaultSize: "s",
    link: { href: "/detection", label: "Coverage" },
    available: (d) => !!soc(d).mitre,
    render: (d) => {
      const m = soc(d).mitre!.top
      return m.length ? <RankedBars valueLabel="alerts" rows={m.map((t) => ({ key: t.id, label: <><span className="font-mono">{t.id}</span>{t.name && <span className="text-muted-foreground"> {t.name}</span>}</>, value: t.alerts }))} /> : <Missing>No alerts mapped to ATT&CK in 7 days.</Missing>
    },
  },
  {
    id: "investigations", title: "Investigations", icon: Microscope, explain: "Cases analysts are looking into, and the verdicts they reached.",
      hint: "Open work and recent verdicts", defaultSize: "s",
    link: { href: "/investigations", label: "Investigations" },
    available: (d) => !!soc(d).investigations,
    render: (d) => {
      const v = soc(d).investigations!
      return <><Big value={v.open} sub="open" /><Facts rows={[[`Concluded · ${short(d)}`, v.concluded], ...Object.entries(v.verdicts).map(([k, n]) => [`Verdict ${k.replace("_", " ")} · ${short(d)}`, n] as [string, number])]} /></>
    },
  },
  {
    id: "ai", title: "AI activity", icon: Bot, explain: "What the AI did: analyses run, and how many AI calls worked or failed.",
      hint: (d) => inRange(d).replace(/^l/, "L"), defaultSize: "s",
    link: { href: "/ai/executions", label: "Executions" },
    available: (d) => !!soc(d).ai,
    render: (d) => {
      const a = soc(d).ai!
      const calls = sum(a.ai_calls), ok = a.ai_calls.succeeded ?? 0
      return (
        <>
          <Big value={sum(a.orchestration_runs)} sub="orchestration runs" />
          <Facts rows={[
            ["Provider", a.provider ? <>{a.provider.name} <span className="font-mono font-normal text-subtle">{a.provider.model}</span></> : "none: rule-based only", a.provider && !a.provider.validated ? "warn" : undefined],
            ["AI calls succeeded", ok],
            ["Failed / refused", calls - ok, calls - ok ? "warn" : undefined],
          ]} />
        </>
      )
    },
  },
  {
    id: "response", title: "Response actions", icon: Zap, explain: "Containment actions requested, approved and executed. Nothing runs without a human approval.",
      hint: "Approvals and execution", defaultSize: "s",
    link: { href: "/automation/actions", label: "Actions" },
    available: (d) => !!soc(d).response,
    render: (d) => {
      const r = soc(d).response!
      return <><Big value={r.executed} sub={`executed · ${short(d)}`} /><Facts rows={[["Awaiting approval", r.awaiting_approval, r.awaiting_approval ? "warn" : undefined], ["Ready to execute", r.ready_to_execute, r.ready_to_execute ? "warn" : undefined], [`Failed · ${short(d)}`, r.failed, r.failed ? "bad" : undefined], ["Playbooks enabled", r.playbooks_enabled]]} /></>
    },
  },
  {
    id: "threat_intel", title: "Threat intelligence", icon: ListChecks, explain: "Known-bad IPs, domains and files from intelligence feeds, used to spot known attackers.",
      hint: "Indicators available for matching", defaultSize: "s",
    link: { href: "/intel/iocs", label: "IOCs" },
    available: (d) => !!soc(d).threat_intel,
    render: (d) => {
      const t = soc(d).threat_intel!
      if (!t.available) return <Missing>{t.reason}</Missing>
      return <><Big value={fmt(t.indicators)} sub={`indicators from ${t.sources} source${t.sources === 1 ? "" : "s"}`} /><Facts rows={[[`New · ${short(d)}`, fmt(t.indicators_new)], ["Threat actors", fmt(t.threat_actors)], ["Known exploited CVEs (KEV)", fmt(t.kev_cves)]]} /></>
    },
  },
  {
    id: "vulnerabilities", title: "Vulnerabilities", icon: KeyRound, explain: "Unpatched weaknesses found on your assets. 'Known exploited' ones are actively used by attackers.",
      hint: "Active findings on your assets", defaultSize: "s",
    link: { href: "/vulnerabilities", label: "Vulnerabilities" },
    available: (d) => !!soc(d).vulnerabilities,
    render: (d) => {
      const v = soc(d).vulnerabilities!
      if (!v.available) return <Missing>{v.reason}</Missing>
      return <><Big value={fmt(v.active)} sub={`findings on ${v.assets} asset${v.assets === 1 ? "" : "s"}`} /><Facts rows={[["Critical / high", `${fmt(v.by_severity.critical ?? 0)} / ${fmt(v.by_severity.high ?? 0)}`, (v.by_severity.critical ?? 0) ? "bad" : undefined], ["Known exploited (KEV)", v.kev_cves, v.kev_cves ? "bad" : "ok"]]} /></>
    },
  },
  {
    id: "detection", title: "Detection coverage", icon: Activity, explain: "Detection rules watching your logs, and how often they matched.",
      hint: "Rules running against your SIEMs", defaultSize: "s",
    link: { href: "/detection", label: "Detection" },
    available: (d) => !!soc(d).detection,
    render: (d) => {
      const x = soc(d).detection!
      return <><Big value={x.library_enabled + x.custom_enabled + x.analytics_enabled} sub="rules and analytics enabled" /><Facts rows={[["SigmaHQ library", x.library_enabled], ["Custom rules", x.custom_enabled], ["Analytics", x.analytics_enabled], [`Hits · ${short(d)}`, x.hits]]} /></>
    },
  },
  {
    id: "integrations", title: "Integration health", icon: Cable, explain: "Whether every connected tool is delivering data. A failing source means blind spots.",
      hint: "Every connector, by type", defaultSize: "l",
    link: { href: "/integrations/siem", label: "Integrations" },
    available: (d) => !!soc(d).integrations,
    render: (d) => {
      const c = soc(d).integrations!.connectors
      if (!c.length) return <Missing>No connector configured.</Missing>
      return (
        <table className="w-full text-xs" data-testid="integration-health">
          <thead className="text-left text-subtle"><tr><th className="pb-1.5 font-normal">Connector</th><th className="pb-1.5 font-normal">Type</th><th className="pb-1.5 font-normal">Last success</th><th className="pb-1.5 text-right font-normal">State</th></tr></thead>
          <tbody>
            {c.map((x) => (
              <tr key={`${x.kind}:${x.name}`} className="border-t">
                <td className="py-1.5"><span className="flex items-center gap-2"><VendorLogo vendor={x.vendor} size={22} /><span><span className="font-medium">{x.name}</span> <span className="text-subtle">{x.vendor}</span></span></span>
                  {x.last_error && x.health !== "healthy" && <span className="block max-w-md truncate text-sev-critical" title={x.last_error}>{x.last_error}</span>}</td>
                <td className="text-muted-foreground">{x.kind_label}</td>
                <td className="text-muted-foreground">{x.last_success_at ? formatRelative(x.last_success_at) : "never"}</td>
                <td className="text-right">{!x.enabled ? <Badge variant="info">disabled</Badge> : x.stale ? <Badge variant="warning">stale</Badge> : x.health === "healthy" ? <Badge variant="success">healthy</Badge> : x.health === "unknown" ? <Badge variant="planned">not checked</Badge> : <Badge variant={x.health === "error" ? "critical" : "warning"}>{x.health}</Badge>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )
    },
  },
  {
    id: "platform", title: "Accounts & access", icon: ShieldCheck, explain: "User accounts and sign-ins to VEXORA itself.",
      hint: "Users, sessions and sign-ins", defaultSize: "m",
    link: { href: "/admin/users", label: "Users" },
    available: (d) => !!d.platform,
    render: (d) => {
      const p = d.platform!
      return (
        <div className="grid grid-cols-3 gap-4">
          <Big value={p.active_users} sub="active users" />
          <Big value={p.active_sessions} sub="active sessions" />
          <Big value={<span className={p.failed_logins ? "text-sev-high" : ""}>{p.failed_logins}</span>} sub={`failed sign-ins · ${short(d)}`} />
          <div className="col-span-3"><Facts rows={[["Without MFA", p.users_without_mfa, p.users_without_mfa ? "warn" : "ok"], ["Locked accounts", p.locked_users, p.locked_users ? "warn" : undefined], ["Disabled accounts", p.disabled_users]]} /></div>
        </div>
      )
    },
  },
  {
    id: "security_activity", title: "Recent security activity", icon: ScrollText, explain: "The latest sign-ins and administrative changes in VEXORA.",
      hint: "Sign-ins and administration", defaultSize: "m",
    link: { href: "/admin/audit", label: "Audit log" },
    available: (d) => !!d.recent_security_activity,
    render: (d) => {
      const a = d.recent_security_activity!
      return a.length === 0 ? <Missing>No activity recorded yet.</Missing> : (
        <ul className="divide-y text-xs">
          {a.slice(0, 8).map((e) => (
            <li key={e.id} className="flex items-center gap-2 py-1.5">
              <OutcomeBadge outcome={e.outcome} />
              <span className="font-medium">{actionLabel(e.action)}</span>
              <span className="min-w-0 truncate text-muted-foreground">{e.actor_label ?? "system"}</span>
              <time className="ml-auto shrink-0 text-subtle">{formatRelative(e.occurred_at)}</time>
            </li>
          ))}
        </ul>
      )
    },
  },
]

export const WIDGET_INDEX = Object.fromEntries(WIDGETS.map((w) => [w.id, w]))

export const DEFAULT_LAYOUT: LayoutItem[] = [
  "posture", "alert_trend", "triage_funnel", "response_times", "incidents", "top_assets", "mitre",
  "investigations", "ai", "response", "threat_intel", "vulnerabilities", "detection", "integrations",
  "platform", "security_activity",
].map((id) => ({ id, size: WIDGET_INDEX[id].defaultSize }))
