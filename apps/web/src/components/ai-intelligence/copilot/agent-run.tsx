"use client"

/**
 * Live SOC agent: streaming client + the run view (used live and for stored messages).
 */

import { ArrowDownRight, Check, ChevronRight, CircleSlash, Loader2, Route, Sparkles, TriangleAlert } from "lucide-react"
import { useState } from "react"

import { Badge } from "@/components/ui/badge"
import { ApiError } from "@/lib/api"
import { cn } from "@/lib/utils"

export type Mode = "auto" | "triage" | "investigate" | "respond" | "intel" | "hunt"
export const MODES: { key: Mode; label: string; agent: string; level?: string }[] = [
  { key: "auto", label: "Auto-route", agent: "Chosen from the question" },
  { key: "triage", label: "Alert triage", agent: "Triage Analyst", level: "L1" },
  { key: "investigate", label: "Deep investigation", agent: "Investigator", level: "L2" },
  { key: "respond", label: "Incident response", agent: "Incident Responder", level: "L2" },
  { key: "intel", label: "Threat intel", agent: "Threat Intel Analyst", level: "L2" },
  { key: "hunt", label: "Threat hunt", agent: "Threat Hunter", level: "L3" },
]

export interface AgentRef { key: string; name: string; level: string }
export interface Step {
  n: number
  id?: string
  tool: string
  title?: string
  value: string
  round: number
  status: "running" | "done" | "error"
  summary?: string
  error?: string
  ms?: number
  reason?: string
  result?: unknown
}
export interface RunState {
  agent?: AgentRef
  routing?: { auto: boolean; reason: string; agent?: AgentRef }
  rounds: { round: number; thought?: string; agent?: AgentRef }[]
  steps: Step[]
  escalations: { from: string; to: string; round: number }[]
  phase: "routing" | "thinking" | "tools" | "answering" | "done" | "stopped" | "failed"
}

export const emptyRun = (): RunState => ({ rounds: [], steps: [], escalations: [], phase: "routing" })

type Ev = Record<string, unknown> & { type: string }

/** Apply one server event to the run state. */
export function reduce(s: RunState, e: Ev): RunState {
  switch (e.type) {
    case "start":
      return { ...s, agent: e.agent as AgentRef, routing: e.routing as RunState["routing"], phase: "thinking" }
    case "thinking":
      return { ...s, phase: "thinking", rounds: [...s.rounds, { round: e.round as number, agent: e.agent as AgentRef }] }
    case "thought":
      return { ...s, phase: "tools", rounds: s.rounds.map((r) => r.round === e.round ? { ...r, thought: e.text as string } : r) }
    case "step": {
      const st = e as unknown as Step
      const i = s.steps.findIndex((x) => x.n === st.n)
      const steps = i < 0 ? [...s.steps, st] : s.steps.map((x, j) => j === i ? { ...x, ...st } : x)
      return { ...s, steps }
    }
    case "escalate":
      return { ...s, agent: e.agent as AgentRef, escalations: [...s.escalations, { from: e.from as string, to: e.to as string, round: e.round as number }] }
    case "answering":
      return { ...s, phase: "answering" }
    case "done":
      return { ...s, phase: e.state === "failed" ? "failed" : "done" }
    default:
      return s
  }
}

function readCookie(name: string): string | undefined {
  for (const part of document.cookie.split("; ")) if (part.startsWith(`${name}=`)) return decodeURIComponent(part.slice(name.length + 1))
  return undefined
}

/** POST and read server-sent events until the stream ends or `signal` aborts it. */
export async function streamAgent(body: Record<string, unknown>, onEvent: (e: Ev) => void, signal: AbortSignal): Promise<void> {
  const headers: Record<string, string> = { "Content-Type": "application/json", Accept: "text/event-stream" }
  const csrf = readCookie("vexora_csrf")
  if (csrf) headers["X-CSRF-Token"] = csrf
  const res = await fetch("/api/v1/copilot/agent/stream", { method: "POST", headers, body: JSON.stringify(body), credentials: "same-origin", signal })
  if (!res.ok || !res.body) {
    let err: { code?: string; message?: string } | undefined
    try { err = (await res.json())?.error } catch { /* not JSON */ }
    throw new ApiError(res.status, err?.code ?? "http_error", err?.message ?? `Request failed (${res.status}).`)
  }
  const reader = res.body.getReader()
  const dec = new TextDecoder()
  let buf = ""
  for (;;) {
    const { done, value } = await reader.read()
    if (done) break
    buf += dec.decode(value, { stream: true })
    let i: number
    while ((i = buf.indexOf("\n\n")) >= 0) {
      const chunk = buf.slice(0, i)
      buf = buf.slice(i + 2)
      for (const line of chunk.split("\n")) if (line.startsWith("data: ")) onEvent(JSON.parse(line.slice(6)))
    }
  }
}

/** A stored agent message's data -> the same run state the live view uses. */
export function fromStored(d: Record<string, unknown>): RunState {
  const tools = (d.tools as Step[] | undefined) ?? []
  const evidence = (d.evidence as Record<string, { result: unknown }> | undefined) ?? {}
  return {
    agent: d.agent as AgentRef,
    routing: d.routing as RunState["routing"],
    rounds: ((d.rounds as { round: number; thought: string; agent: string }[] | undefined) ?? []).map((r) => ({ round: r.round, thought: r.thought })),
    steps: tools.map((t, i) => ({ ...t, n: i + 1, status: t.error ? "error" : "done", result: t.id ? evidence[t.id]?.result : undefined })),
    escalations: (d.escalations as RunState["escalations"]) ?? [],
    phase: d.state === "stopped" ? "stopped" : d.state === "failed" ? "failed" : "done",
  }
}

function LevelBadge({ level }: { level?: string }) {
  if (!level) return null
  return <Badge variant={level === "L3" ? "critical" : level === "L2" ? "high" : "info"} className="font-mono text-[10px]">{level}</Badge>
}

function StepRow({ s }: { s: Step }) {
  const [open, setOpen] = useState(false)
  const can = s.status === "done" && s.result !== undefined
  return (
    <li className="text-xs">
      <div className="flex items-center gap-2 py-1">
        {s.status === "running" ? <Loader2 className="size-3.5 shrink-0 animate-spin text-primary" aria-label="running" />
          : s.status === "done" ? <Check className="size-3.5 shrink-0 text-sev-low" aria-label="done" />
          : <CircleSlash className="size-3.5 shrink-0 text-sev-high" aria-label="failed" />}
        <span className="shrink-0 font-medium">{s.title ?? s.tool}</span>
        {s.value && <span className="min-w-0 truncate font-mono text-[11px] text-subtle">{s.value}</span>}
        <span className="ml-auto flex shrink-0 items-center gap-2 text-[11px] text-subtle">
          {s.status === "error" ? <span className="text-sev-high">{s.error}</span> : s.summary}
          {s.id && <span className="font-mono">{s.id}</span>}
          {s.ms !== undefined && <span className="tabular">{s.ms < 1000 ? `${s.ms} ms` : `${(s.ms / 1000).toFixed(1)} s`}</span>}
          {can && (
            <button type="button" className="flex items-center gap-0.5 text-muted-foreground hover:text-foreground" onClick={() => setOpen((o) => !o)} aria-expanded={open}>
              View results <ChevronRight className={cn("size-3 transition-transform", open && "rotate-90")} />
            </button>
          )}
        </span>
      </div>
      {open && <pre className="mb-1 ml-5 max-h-64 overflow-auto rounded-md border bg-muted/40 p-2 text-[11px] whitespace-pre-wrap">{JSON.stringify(s.result, null, 2)}</pre>}
    </li>
  )
}

/** The agent's work: routing, each round's thought and tool calls, escalations. */
export function RunView({ run, live }: { run: RunState; live?: boolean }) {
  const done = run.steps.filter((s) => s.status === "done").length
  const [showThoughts, setShowThoughts] = useState(true)
  return (
    <div className="flex flex-col gap-2" data-testid="agent-run">
      {(run.routing?.agent ?? run.agent) && (
        <p className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
          <Route className="size-3.5" />
          {run.routing?.auto ? "Routed to" : "Working as"} <span className="font-medium text-foreground">{(run.routing?.agent ?? run.agent)!.name}</span> <LevelBadge level={(run.routing?.agent ?? run.agent)!.level} />
          {run.routing?.reason && <span className="text-subtle">· {run.routing.reason}</span>}
        </p>
      )}
      {(run.rounds.length > 0 || run.steps.length > 0) && (
        <div className="rounded-lg border bg-muted/20">
          <div className="flex items-center gap-2 border-b px-3 py-1.5 text-[11px] text-muted-foreground">
            <span className="font-medium text-foreground">Agent actions</span>
            <span className="tabular">{done} completed</span>
            {run.steps.some((s) => s.status === "error") && <span className="text-sev-high">{run.steps.filter((s) => s.status === "error").length} failed</span>}
            {run.rounds.some((r) => r.thought) && (
              <button type="button" className="ml-auto hover:text-foreground" onClick={() => setShowThoughts((v) => !v)}>
                {showThoughts ? "Hide" : "Show"} thought process
              </button>
            )}
          </div>
          <ol className="flex flex-col gap-1 px-3 py-2">
            {run.rounds.map((r) => (
              <li key={r.round}>
                {showThoughts && r.thought && <p className="mb-0.5 text-[11px] text-muted-foreground italic">Round {r.round}: {r.thought}</p>}
                {showThoughts && !r.thought && live && run.phase === "thinking" && r.round === run.rounds.length && (
                  <p className="flex items-center gap-1.5 text-[11px] text-muted-foreground"><Loader2 className="size-3 animate-spin" /> Planning round {r.round}…</p>
                )}
                <ul>{run.steps.filter((s) => s.round === r.round).map((s) => <StepRow key={s.n} s={s} />)}</ul>
                {run.escalations.filter((e) => e.round === r.round).map((e, i) => (
                  <p key={i} className="my-1 flex items-center gap-1.5 rounded-md border border-sev-high/30 bg-sev-high/5 px-2 py-1 text-[11px]">
                    <ArrowDownRight className="size-3.5 text-sev-high" /> Escalated from {e.from} to <span className="font-medium">{e.to}</span>
                  </p>
                ))}
              </li>
            ))}
            {run.rounds.length === 0 && run.steps.map((s) => <StepRow key={s.n} s={s} />)}
          </ol>
        </div>
      )}
      {live && run.phase === "answering" && <p className="flex items-center gap-2 text-xs text-muted-foreground"><Sparkles className="size-3.5 animate-pulse text-primary" /> Writing the answer from {done} result{done === 1 ? "" : "s"}…</p>}
      {live && run.phase === "routing" && <p className="flex items-center gap-2 text-xs text-muted-foreground"><Loader2 className="size-3.5 animate-spin" /> Routing to the right agent…</p>}
      {run.phase === "stopped" && <p className="flex items-center gap-1.5 text-xs text-sev-medium"><TriangleAlert className="size-3.5" /> Stopped by the analyst before the answer.</p>}
    </div>
  )
}
