"use client"

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { EyeOff, MessageSquarePlus, Send, Sparkles, Square, Trash2, Wrench } from "lucide-react"
import { useSearchParams } from "next/navigation"
import { useRef, useState } from "react"

import { emptyRun, fromStored, MODES, reduce, RunView, streamAgent, type Mode, type RunState } from "@/components/ai-intelligence/copilot/agent-run"

import { PageHeader } from "@/components/layout/page-header"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Textarea } from "@/components/ui/textarea"
import { api } from "@/lib/api"
import { formatRelative } from "@/lib/format"
import { toastError } from "@/lib/hooks"
import { cn } from "@/lib/utils"

interface Conv { id: string; title: string; updated_at: string }
interface ToolRun { id?: string; tool: string; value: string; reason?: string; error?: string }
export interface CopilotMsg {
  id: string
  role: "user" | "assistant"
  content: string
  created_at: string
  data: {
    mode?: "ai" | "lookup_only"
    tools?: ToolRun[]
    evidence?: Record<string, { tool: string; input: string; result: unknown }>
    evidence_ids?: string[]
    confidence?: string
    limitations?: string[]
    follow_up_questions?: string[]
    validation?: string[]
    ai?: { provider: string; model: string; pseudonymized: boolean; entities_masked: number }
    skills_applied?: { key: string; name: string; version: string }[]
    agent?: { key: string; name: string; level: string }
    state?: string
  }
}

const TASKS: { label: string; mode: Mode; q: string }[] = [
  { label: "Investigate the alert spike", mode: "hunt", q: "Investigate the current alert volume autonomously: compare with the baseline, find what drives it, separate noise from real threats and recommend next steps." },
  { label: "Triage critical alerts", mode: "triage", q: "Triage the high and critical alerts of the last 24 hours: which are likely benign, which need an analyst, and why?" },
  { label: "Open incident workload", mode: "respond", q: "Summarise the open incidents: priority, owner, containment state and the response actions waiting for approval. What should we do first?" },
  { label: "Full security assessment", mode: "investigate", q: "Give me a full security assessment of the last 24 hours: alerts, incidents, investigations, threat intelligence matches, vulnerabilities and integration health." },
  { label: "Threat actor exposure", mode: "intel", q: "Which threat actors and known-exploited CVEs are relevant to what we see in our alerts and vulnerabilities?" },
  { label: "Integration health", mode: "investigate", q: "Are all integrations healthy? Which connectors fail or are stale, and what is the impact on detection?" },
]

export function CopilotView() {
  const qc = useQueryClient()
  const initial = useSearchParams().get("c")
  const [active, setActive] = useState<string | null>(initial)
  const [question, setQuestion] = useState("")
  const [pending, setPending] = useState<string | null>(null)
  const convs = useQuery({ queryKey: ["copilot", "convs"], queryFn: () => api<Conv[]>("/copilot/conversations") })
  const conv = useQuery({
    queryKey: ["copilot", "conv", active],
    queryFn: () => api<Conv & { messages: CopilotMsg[] }>(`/copilot/conversations/${active}`),
    enabled: !!active,
  })
  const tools = useQuery({ queryKey: ["copilot", "tools"], queryFn: () => api<{ name: string; title: string; description: string }[]>("/copilot/tools") })
  const params = useSearchParams()
  const [mode, setMode] = useState<Mode>(() => (MODES.some((m) => m.key === params.get("mode")) ? params.get("mode") as Mode : "auto"))
  const [run, setRun] = useState<RunState | null>(null)
  const abort = useRef<AbortController | null>(null)
  const running = run !== null && !["done", "failed", "stopped"].includes(run.phase)
  const ask = async (q: string, m: Mode) => {
    setPending(q); setQuestion(""); setRun(emptyRun())
    const ctrl = new AbortController()
    abort.current = ctrl
    let cid: string | null = active
    try {
      await streamAgent({ question: q, conversation_id: active, mode: m === "auto" ? null : m }, (e) => {
        if (e.type === "start") cid = (e.conversation as { id: string }).id
        setRun((r) => reduce(r ?? emptyRun(), e))
      }, ctrl.signal)
    } catch (e) {
      if (ctrl.signal.aborted) setRun((r) => r && { ...r, phase: "stopped" })
      else { setQuestion(q); toastError(e) }
    } finally {
      abort.current = null
      if (cid) setActive(cid)
      // the server stores a stopped run while it unwinds; give it a moment before refreshing
      setTimeout(() => {
        void qc.invalidateQueries({ queryKey: ["copilot"] }).then(() => { setPending(null); setRun(null) })
      }, ctrl.signal.aborted ? 600 : 0)
    }
  }
  const remove = useMutation({
    mutationFn: (id: string) => api(`/copilot/conversations/${id}`, { method: "DELETE" }),
    onSuccess: (_, id) => { if (active === id) setActive(null); void qc.invalidateQueries({ queryKey: ["copilot", "convs"] }) },
    onError: (e) => toastError(e),
  })
  const send = (q: string, m: Mode = mode) => { if (q.trim().length >= 2 && !running) void ask(q.trim(), m) }
  const messages = active ? conv.data?.messages ?? [] : []
  return (
    <>
      <PageHeader title="AI Copilot"
        description="A team of SOC agents (L1 triage, L2 investigation, response and intel, L3 hunting) works through your question live: it picks read-only tools, runs them with your permissions, escalates when needed and answers from the results, citing them (E1, E2, …). It recommends actions; it never takes them." />
      <div className="grid gap-4 lg:grid-cols-[260px_minmax(0,1fr)]">
        <aside className="flex flex-col gap-2 rounded-lg border bg-card p-2" aria-label="Conversations">
          <Button variant="outline" size="sm" onClick={() => setActive(null)}><MessageSquarePlus className="size-4" /> New conversation</Button>
          <ul className="flex flex-col gap-0.5 text-xs" data-testid="copilot-conversations">
            {convs.data?.map((c) => (
              <li key={c.id} className={cn("group flex items-center gap-1 rounded-md px-2 py-1.5", active === c.id ? "bg-secondary" : "hover:bg-muted")}>
                <button type="button" className="min-w-0 flex-1 truncate text-left" onClick={() => setActive(c.id)} title={c.title}>{c.title}</button>
                <span className="shrink-0 text-[10px] text-subtle">{formatRelative(c.updated_at)}</span>
                <button type="button" aria-label="Delete conversation" className="opacity-0 group-hover:opacity-100" onClick={() => remove.mutate(c.id)}><Trash2 className="size-3 text-muted-foreground" /></button>
              </li>
            ))}
          </ul>
          {tools.data && (
            <details className="mt-auto rounded-sm border p-2 text-[11px]">
              <summary className="cursor-pointer text-muted-foreground"><Wrench className="inline size-3" /> {tools.data.length} tools available to you</summary>
              <ul className="mt-1 space-y-1">{tools.data.map((t) => <li key={t.name}><span className="font-mono">{t.name}</span><span className="block text-subtle">{t.description}</span></li>)}</ul>
            </details>
          )}
        </aside>
        <section className="flex min-h-[60vh] flex-col rounded-lg border bg-card" aria-label="Chat">
          <div className="flex flex-1 flex-col gap-4 overflow-y-auto p-4" data-testid="copilot-messages">
            {messages.length === 0 && !pending && (
              <div className="m-auto flex max-w-2xl flex-col items-center gap-4 py-8 text-center">
                <div>
                  <p className="text-sm font-medium">What should the SOC agents work on?</p>
                  <p className="mt-1 text-xs text-muted-foreground">Pick a task or ask your own question. You can watch every step and stop the run at any time.</p>
                </div>
                <div className="grid w-full gap-2 sm:grid-cols-2 lg:grid-cols-3">
                  {TASKS.map((t) => {
                    const md = MODES.find((x) => x.key === t.mode)!
                    return (
                      <button key={t.label} type="button" onClick={() => send(t.q, t.mode)}
                        className="flex flex-col items-start gap-1 rounded-lg border bg-background px-3 py-2.5 text-left hover:border-primary/50 hover:bg-muted/40">
                        <span className="text-[13px] font-medium">{t.label}</span>
                        <span className="text-[11px] text-subtle">{md.agent} · {md.level}</span>
                      </button>
                    )
                  })}
                </div>
              </div>
            )}
            {messages.map((m) => m.role === "user"
              ? <p key={m.id} className="max-w-[80%] self-end rounded-lg bg-secondary px-3 py-2 text-sm whitespace-pre-wrap">{m.content}</p>
              : <Answer key={m.id} m={m} onAsk={send} />)}
            {pending && (
              <>
                <p className="max-w-[80%] self-end rounded-lg bg-secondary px-3 py-2 text-sm whitespace-pre-wrap">{pending}</p>
                {run && <div className="max-w-[90%]"><RunView run={run} live /></div>}
              </>
            )}
          </div>
          <div className="border-t p-3">
            <div className="mb-2 flex flex-wrap items-center gap-1.5" role="radiogroup" aria-label="Agent">
              {MODES.map((m) => (
                <button key={m.key} type="button" role="radio" aria-checked={mode === m.key} disabled={running}
                  onClick={() => setMode(m.key)} title={m.agent}
                  className={cn("rounded-full border px-2.5 py-0.5 text-[11px]", mode === m.key ? "border-primary bg-primary/10 text-foreground" : "text-muted-foreground hover:bg-muted")}>
                  {m.label}{m.level && <span className="ml-1 font-mono text-[10px] text-subtle">{m.level}</span>}
                </button>
              ))}
            </div>
            <form className="flex gap-2" onSubmit={(e) => { e.preventDefault(); send(question) }}>
              <Textarea aria-label="Question" rows={2} className="min-h-0 flex-1 resize-none" placeholder="Ask the agents to triage, investigate, hunt or look something up… (Shift+Enter for a new line)" value={question}
                onChange={(e) => setQuestion(e.target.value)}
                onKeyDown={(e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); send(question) } }} />
              {running
                ? <Button type="button" variant="destructive" onClick={() => abort.current?.abort()} aria-label="Stop"><Square className="size-4" /></Button>
                : <Button type="submit" disabled={question.trim().length < 2} aria-label="Send"><Send className="size-4" /></Button>}
            </form>
          </div>
        </section>
      </div>
    </>
  )
}

export function Answer({ m, onAsk }: { m: CopilotMsg; onAsk: (q: string) => void }) {
  const d = m.data
  const cited = new Set(d.evidence_ids ?? [])
  const isAgent = !!d.agent
  return (
    <div className="flex max-w-[90%] flex-col gap-2 text-sm" data-testid="copilot-answer">
      {isAgent && <RunView run={fromStored(d as Record<string, unknown>)} />}
      <p className="flex items-center gap-1.5 text-[11px] text-subtle">
        <Sparkles className="size-3 text-primary" />
        {d.state === "stopped" ? <Badge variant="warning">stopped</Badge> : d.mode === "ai" && d.ai ? <>{d.ai.provider} · <span className="font-mono">{d.ai.model}</span> · confidence {d.confidence}</> : <Badge variant="warning">lookups only, no AI</Badge>}
        {d.ai?.pseudonymized && <span className="inline-flex items-center gap-1"><EyeOff className="size-3" /> {d.ai.entities_masked} values masked</span>}
      </p>
      <p className="whitespace-pre-wrap">{m.content}</p>
      {(d.skills_applied?.length ?? 0) > 0 && (
        <p className="text-[11px] text-subtle" data-testid="copilot-skills">Methodology from skills: {d.skills_applied!.map((s) => `${s.name} v${s.version}`).join(", ")}</p>
      )}
      {!isAgent && d.tools && d.tools.length > 0 && (
        <div className="flex flex-col gap-1 text-xs">
          {d.tools.map((t, i) => t.id && d.evidence?.[t.id] ? (
            <details key={i} className="rounded-sm border px-2 py-1">
              <summary className="cursor-pointer"><Badge variant={cited.has(t.id) ? "info" : "outline"} className="font-mono">{t.id}</Badge> <span className="font-mono">{t.tool.startsWith("skill:") ? `skill ${t.tool.slice(6)}` : t.tool}</span> {t.value && <span className="font-mono text-subtle">{t.value}</span>}{cited.has(t.id) && <span className="text-subtle"> · cited</span>}</summary>
              <pre className="mt-1 max-h-64 overflow-auto text-[11px] whitespace-pre-wrap">{JSON.stringify(d.evidence[t.id].result, null, 2)}</pre>
            </details>
          ) : <p key={i} className="text-subtle"><span className="font-mono">{t.tool}</span> {t.value}: {t.error}</p>)}
        </div>
      )}
      {(d.limitations?.length ?? 0) > 0 && <ul className="list-disc pl-5 text-xs text-muted-foreground">{d.limitations!.map((l, i) => <li key={i}>{l}</li>)}</ul>}
      {(d.validation?.length ?? 0) > 0 && <p className="text-[11px] text-sev-medium">{d.validation!.join("; ")}</p>}
      {(d.follow_up_questions?.length ?? 0) > 0 && (
        <p className="flex flex-wrap gap-1.5">{d.follow_up_questions!.map((q) => <button key={q} type="button" className="rounded-full border px-2.5 py-0.5 text-xs hover:bg-muted" onClick={() => onAsk(q)}>{q}</button>)}</p>
      )}
    </div>
  )
}
