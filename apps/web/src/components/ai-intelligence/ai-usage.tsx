"use client"

import { useQuery } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { Activity, Database, Gauge, PenLine, Sigma, Timer, Zap } from "lucide-react"

import { fmt, RankedBars } from "@/components/reporting/dashboard/charts"
import { Switch } from "@/components/ui/switch"
import { api } from "@/lib/api"
import { cn } from "@/lib/utils"

interface Usage {
  hours: number; mine: boolean; bucket: "hour" | "day"
  calls: number; succeeded: number; models: number; input_tokens: number; output_tokens: number
  avg_tokens_per_call: number | null; avg_latency_ms: number | null
  cache: { read_tokens: number; write_tokens: number; hit_calls: number; hit_rate_calls: number | null; hit_rate: number | null }
  per_day: { date: string; calls: number; input: number; output: number; cached: number }[]
  per_task: { task: string; calls: number; input: number; output: number }[]
  per_model: { provider: string; kind: string; strategy: string; model: string; calls: number; input: number; output: number; avg_latency_ms: number | null; cached: number; cache_write: number; hits: number }[]
  per_user: { user: string; calls: number; tokens: number }[]
}

const RANGES: [string, string][] = [["24h", "Last 24h"], ["7d", "Last 7 days"], ["30d", "Last 30 days"], ["90d", "Last 90 days"]]
const TASK_LABEL: Record<string, string> = {
  copilot_plan: "Copilot · plan", copilot_answer: "Copilot · answer",
  copilot_agent_round: "Agent · reasoning round", copilot_agent_answer: "Agent · answer",
  triage: "Alert triage", investigation: "Investigation analysis",
}
const pct = (v: number | null | undefined) => (v == null ? "—" : `${(v * 100).toFixed(1)}%`)

function Stat({ icon: Icon, label, value, sub, tone }: { icon: typeof Zap; label: string; value: ReactNode; sub: ReactNode; tone?: string }) {
  return (
    <div className="rounded-xl border bg-card p-4 shadow-xs">
      <p className="flex items-center gap-2 text-xs text-muted-foreground"><Icon className={cn("size-3.5", tone ?? "text-primary")} aria-hidden />{label}</p>
      <p className="mt-2 text-[26px] leading-none font-semibold tracking-tight tabular">{value}</p>
      <p className="mt-1.5 text-[11px] text-subtle">{sub}</p>
    </div>
  )
}

export interface UsageFilter { range: string; mine: boolean }

/** Shared query for the token-usage and prompt-caching tabs. */
export function useAIUsage(f: UsageFilter) {
  return useQuery({
    queryKey: ["ai", "usage", f.range, f.mine],
    queryFn: () => api<Usage>("/ai/usage", { query: { range: f.range, mine: f.mine || undefined } }),
    placeholderData: (p) => p,
  })
}

export function UsageToolbar({ f, onChange }: { f: UsageFilter; onChange: (f: UsageFilter) => void }) {
  return (
    <div className="flex items-center gap-3">
      <label className="flex items-center gap-2 text-xs text-muted-foreground">My usage only <Switch checked={f.mine} onCheckedChange={(mine) => onChange({ ...f, mine })} aria-label="My usage only" /></label>
      <select aria-label="Period" value={f.range} onChange={(e) => onChange({ ...f, range: e.target.value })} className="h-8 rounded-md border bg-background px-2 text-xs">
        {RANGES.map(([k, l]) => <option key={k} value={k}>{l}</option>)}
      </select>
    </div>
  )
}

function Empty({ u, mine }: { u: Usage | undefined; mine: boolean }) {
  if (!u) return <p className="text-xs text-muted-foreground">Loading…</p>
  return <p className="rounded-lg border border-dashed px-4 py-10 text-center text-xs text-muted-foreground">{mine ? "You made no AI calls in this period." : "No AI calls in this period."}</p>
}

/** Volume: tokens, requests, trend, and where they go. */
export function TokenUsage({ f }: { f: UsageFilter }) {
  const q = useAIUsage(f)
  const u = q.data
  if (!u || u.calls === 0) return <Empty u={u} mine={f.mine} />
  const total = u.input_tokens + u.output_tokens
  const max = Math.max(1, ...u.per_day.map((d) => d.input + d.output))
  const when = (d: string) => (u.bucket === "hour" ? new Date(d).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" }) : new Date(`${d}T00:00:00`).toLocaleDateString(undefined, { day: "numeric", month: "short" }))
  return (
    <div className={cn("grid gap-4 transition-opacity", q.isFetching && "opacity-80")} data-testid="ai-usage">
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <Stat icon={Sigma} label="Total tokens" value={fmt(total)} sub={`${fmt(u.input_tokens)} in / ${fmt(u.output_tokens)} out`} />
        <Stat icon={Activity} label="API requests" value={fmt(u.calls)} sub={`${u.models} model${u.models === 1 ? "" : "s"}`} />
        <Stat icon={Gauge} label="Avg tokens / request" value={u.avg_tokens_per_call != null ? fmt(u.avg_tokens_per_call) : "—"} sub="per API call" />
        <Stat icon={Timer} label="Reliability" value={pct(u.calls ? u.succeeded / u.calls : null)} sub={`${fmt(u.calls - u.succeeded)} failed or refused · ${u.avg_latency_ms != null ? (u.avg_latency_ms / 1000).toFixed(1) : "—"} s avg latency`} />
      </div>
      <div className="grid gap-4 lg:grid-cols-[minmax(0,1.4fr)_minmax(0,1fr)]">
        <section className="rounded-xl border bg-card p-4">
          <h3 className="text-[13px] font-semibold">Tokens per {u.bucket}</h3>
          <ol className="mt-4 flex h-44 items-end gap-[2px]" aria-label={`Tokens per ${u.bucket}`}>
            {u.per_day.map((d) => {
              const fresh = Math.max(0, d.input - d.cached)
              return (
                <li key={d.date} className="flex h-full flex-1 flex-col justify-end gap-px" title={`${when(d.date)}: ${fmt(d.calls)} calls · ${fmt(d.cached)} cached in · ${fmt(fresh)} new in · ${fmt(d.output)} out`}>
                  <span className="block rounded-t-[3px] bg-[var(--chart-mark)]" style={{ height: `${(d.output / max) * 100}%` }} />
                  <span className="block bg-[var(--chart-mark)] opacity-55" style={{ height: `${(fresh / max) * 100}%` }} />
                  <span className="block bg-emerald-500/70" style={{ height: `${(d.cached / max) * 100}%` }} />
                </li>
              )
            })}
          </ol>
          <div className="mt-2 flex flex-wrap items-center justify-between gap-2 text-[10px] text-subtle">
            <span>{u.per_day[0] && when(u.per_day[0].date)}</span>
            <span className="flex gap-3">
              <span className="flex items-center gap-1"><span className="size-2 rounded-[2px] bg-emerald-500/70" />cached input</span>
              <span className="flex items-center gap-1"><span className="size-2 rounded-[2px] bg-[var(--chart-mark)] opacity-55" />new input</span>
              <span className="flex items-center gap-1"><span className="size-2 rounded-[2px] bg-[var(--chart-mark)]" />output</span>
            </span>
            <span>{u.per_day.at(-1) && when(u.per_day.at(-1)!.date)}</span>
          </div>
        </section>
        <section className="grid content-start gap-5 rounded-xl border bg-card p-4">
          <div>
            <h3 className="mb-2.5 text-[13px] font-semibold">By task</h3>
            <RankedBars valueLabel="calls" rows={u.per_task.slice(0, 6).map((t) => ({ key: t.task, label: TASK_LABEL[t.task] ?? t.task.replace(/_/g, " "), value: t.calls }))} />
          </div>
          {u.per_user.length > 0 && (
            <div data-testid="usage-by-user">
              <h3 className="mb-2.5 text-[13px] font-semibold">By user <span className="font-normal text-subtle">(tokens)</span></h3>
              <RankedBars valueLabel="tokens" rows={u.per_user.map((x) => ({ key: x.user, label: x.user === "automation" ? <span className="text-muted-foreground">Automation (triage, orchestration)</span> : x.user, value: x.tokens }))} />
            </div>
          )}
        </section>
      </div>
    </div>
  )
}

/** How much of the input came from provider prompt caches, per model. */
export function PromptCaching({ f }: { f: UsageFilter }) {
  const q = useAIUsage(f)
  const u = q.data
  if (!u || u.calls === 0) return <Empty u={u} mine={f.mine} />
  return (
    <div className={cn("grid gap-4 transition-opacity", q.isFetching && "opacity-80")} data-testid="prompt-caching">
      <div className="grid gap-3 sm:grid-cols-3">
        <Stat icon={Zap} tone="text-emerald-500" label="Cache hit rate" value={pct(u.cache.hit_rate_calls)} sub={`${fmt(u.cache.hit_calls)} / ${fmt(u.calls)} requests read from cache`} />
        <Stat icon={Database} tone="text-emerald-500" label="Tokens cached" value={pct(u.cache.hit_rate)} sub={`${fmt(u.cache.read_tokens)} of ${fmt(u.input_tokens)} input tokens`} />
        <Stat icon={PenLine} tone="text-emerald-500" label="Cache writes" value={fmt(u.cache.write_tokens)} sub="tokens stored for later calls (Anthropic reports this)" />
      </div>
      <section className="rounded-xl border bg-card">
        <header className="border-b px-4 py-3">
          <h3 className="text-[13px] font-semibold">Cache impact by provider / model</h3>
          <p className="text-[11px] text-subtle">Repeated prompt parts (instructions, tool catalogue) read from the provider&apos;s cache are cheaper and faster.</p>
        </header>
        <div className="overflow-x-auto">
          <table className="w-full text-xs" data-testid="cache-by-model">
            <thead className="bg-muted/30 text-left text-subtle"><tr><th className="px-4 py-2 font-normal">Provider</th><th className="font-normal">Model</th><th className="font-normal">Strategy</th><th className="text-right font-normal">Requests</th><th className="text-right font-normal">Hits</th><th className="w-48 pl-4 font-normal">Cached share of input</th><th className="text-right font-normal">Cache write</th><th className="px-4 text-right font-normal">Latency</th></tr></thead>
            <tbody>{u.per_model.map((m) => {
              const share = m.input ? m.cached / m.input : 0
              return (
                <tr key={`${m.provider}/${m.model}`} className="border-t">
                  <td className="px-4 py-2 font-medium">{m.provider}</td>
                  <td className="font-mono text-[11px] text-muted-foreground">{m.model}</td>
                  <td><span className="rounded-full border px-2 py-0.5 text-[10px] text-muted-foreground">{m.strategy}</span></td>
                  <td className="text-right tabular">{fmt(m.calls)}</td>
                  <td className="text-right tabular">{fmt(m.hits)}</td>
                  <td className="pl-4"><span className="flex items-center gap-2"><span className="h-1.5 flex-1 overflow-hidden rounded-full bg-muted"><span className="block h-full rounded-full bg-emerald-500/80" style={{ width: `${Math.round(share * 100)}%` }} /></span><span className="w-20 text-right tabular text-muted-foreground">{m.cached ? `${fmt(m.cached)} · ${Math.round(share * 100)}%` : "—"}</span></span></td>
                  <td className="text-right tabular">{m.cache_write ? fmt(m.cache_write) : "—"}</td>
                  <td className="px-4 text-right tabular">{m.avg_latency_ms != null ? `${(m.avg_latency_ms / 1000).toFixed(1)} s` : "—"}</td>
                </tr>
              )
            })}</tbody>
          </table>
        </div>
      </section>
    </div>
  )
}
