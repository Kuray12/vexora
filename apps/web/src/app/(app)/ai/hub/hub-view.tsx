"use client"

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import Link from "next/link"
import { useSearchParams } from "next/navigation"
import { useMemo, useState } from "react"
import { ArrowRight, BookOpen, BookText, Library, Loader2, MessageSquare, Pencil, RotateCcw, Search, Wrench } from "lucide-react"
import { toast } from "sonner"

import { KnowledgeDialog } from "@/components/ai-intelligence/knowledge"
import { FormError } from "@/components/auth/form-bits"
import { PageHeader } from "@/components/layout/page-header"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { ErrorState, LoadingState } from "@/components/ui/states"
import { Switch } from "@/components/ui/switch"
import { Textarea } from "@/components/ui/textarea"
import { api, errorLines } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import { cn } from "@/lib/utils"

interface Agent {
  key: string; name: string; level: string; enabled: boolean; can_disable: boolean
  persona: string; default_persona: string; rounds: number; default_rounds: number
  tools: string[] | null; tool_count: number; skills: string[]; shared_skills: number
  knowledge: number; shared_knowledge: number
  customized: boolean; runs_7d: number; finished_7d: number
}
interface Hub { agents: Agent[]; chain: { level: string; agents: string[]; rule: string }[]; tool_total: number }
interface Tool { name: string; title: string; description: string; group: string }
interface SkillRow { key: string; name: string; description: string; version: string; enabled: boolean; tags: string[]; assigned: boolean; shared: boolean }

const LEVEL_VARIANT: Record<string, "info" | "high" | "critical"> = { L1: "info", L2: "high", L3: "critical" }
const MODE_KEY: Record<string, string> = { triage: "triage", investigator: "investigate", responder: "respond", intel: "intel", hunter: "hunt" }
const MODE_OF: Record<string, string> = { triage: "Alert triage", investigator: "Deep investigation", responder: "Incident response", intel: "Threat intel", hunter: "Threat hunt" }

export function HubView() {
  const { can } = useAuth()
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ["copilot", "hub"], queryFn: () => api<Hub>("/copilot/agents") })
  const [dialog, setDialog] = useState<{ kind: "tools" | "skills" | "persona" | "knowledge"; agent: Agent } | null>(null)
  const params = useSearchParams()
  const [library, setLibrary] = useState(params.get("knowledge") === "library")
  const save = useMutation({
    mutationFn: (v: { a: Agent; patch: { enabled?: boolean; persona?: string | null; tools?: string[] | null; rounds?: number | null } }) =>
      api(`/copilot/agents/${v.a.key}`, { method: "PUT", body: {
        enabled: v.a.enabled, persona: v.a.persona === v.a.default_persona ? null : v.a.persona,
        tools: v.a.tools, rounds: v.a.rounds === v.a.default_rounds ? null : v.a.rounds, ...v.patch,
      } }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["copilot", "hub"] }),
    onError: (e) => toast.error(errorLines(e).join("; ")),
  })
  if (q.isPending) return <><PageHeader title="Agent Hub" /><LoadingState /></>
  if (q.isError) return <><PageHeader title="Agent Hub" /><ErrorState error={q.error} onRetry={() => void q.refetch()} /></>
  const byKey = Object.fromEntries(q.data.agents.map((a) => [a.key, a]))
  const manage = can("ai.settings") || can("ai.manage")
  return (
    <>
      <PageHeader title="Agent Hub"
        description="The SOC agent team behind AI Copilot. Each agent has a level, a persona, the tools it may call, the skills whose methodology it applies and its own knowledge base (your SOPs, runbooks and notes). Tools always run with the permissions of the analyst who asked; agents analyse and recommend, never act."
        actions={<div className="flex gap-2">
          <Button variant="outline" size="sm" onClick={() => setLibrary(true)}><Library className="size-3.5" /> Knowledge library</Button>
          <Button variant="outline" size="sm" asChild><Link href="/ai/copilot"><MessageSquare className="size-3.5" /> Open AI Copilot</Link></Button>
        </div>} />

      <section className="mb-5 rounded-lg border bg-card p-4" aria-label="Escalation chain">
        <h2 className="text-[13px] font-semibold">Escalation chain</h2>
        <p className="text-[11px] text-subtle">How work moves between levels during a run. Auto-routing picks the agent from the question; a disabled agent hands over to the L2 investigator.</p>
        <ol className="mt-3 grid gap-2 md:grid-cols-3">
          {q.data.chain.map((c, i) => (
            <li key={c.level} className="relative rounded-md border bg-background px-3 py-2.5">
              <div className="flex flex-wrap items-center gap-1.5">
                <Badge variant={LEVEL_VARIANT[c.level]} className="font-mono">{c.level}</Badge>
                {c.agents.map((k) => <span key={k} className={cn("text-xs font-medium", byKey[k] && !byKey[k].enabled && "text-subtle line-through")}>{byKey[k]?.name ?? k}</span>).reduce<React.ReactNode[]>((acc, el, j) => j ? [...acc, <span key={`s${j}`} className="text-subtle">·</span>, el] : [el], [])}
              </div>
              <p className="mt-1 text-[11px] text-muted-foreground">{c.rule}</p>
              {i < q.data.chain.length - 1 && <ArrowRight className="absolute top-1/2 -right-3.5 z-10 hidden size-4 -translate-y-1/2 text-subtle md:block" aria-hidden />}
            </li>
          ))}
        </ol>
      </section>

      <div className="grid gap-4 lg:grid-cols-2 2xl:grid-cols-3" data-testid="agent-cards">
        {q.data.agents.map((a) => (
          <section key={a.key} className={cn("flex flex-col rounded-lg border bg-card p-4", !a.enabled && "opacity-60")} aria-label={a.name}>
            <header className="flex items-start gap-2">
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-1.5">
                  <h3 className="text-sm font-semibold">{a.name}</h3>
                  <Badge variant={LEVEL_VARIANT[a.level]} className="font-mono text-[10px]">{a.level}</Badge>
                  {a.customized && <Badge variant="outline" className="text-[10px]">customised</Badge>}
                  {!a.enabled && <Badge variant="planned">disabled</Badge>}
                </div>
                <p className="mt-0.5 text-[11px] text-subtle">Mode “{MODE_OF[a.key]}” · {a.runs_7d} run{a.runs_7d === 1 ? "" : "s"} in 7 days</p>
              </div>
              <Switch checked={a.enabled} disabled={!manage || !a.can_disable || save.isPending} aria-label={`Enable ${a.name}`}
                title={a.can_disable ? undefined : "The investigator is the fallback agent and is always on"}
                onCheckedChange={(v) => save.mutate({ a, patch: { enabled: v } })} />
            </header>
            <p className="mt-3 line-clamp-3 text-xs text-muted-foreground">{a.persona}</p>
            <div className="mt-3 flex flex-wrap gap-1.5 text-[11px]">
              <button type="button" onClick={() => setDialog({ kind: "tools", agent: a })} className="inline-flex items-center gap-1 rounded-md border px-2 py-0.5 hover:bg-muted">
                <Wrench className="size-3" /> {a.tools === null ? `All ${a.tool_count} tools` : `${a.tool_count} of ${q.data.tool_total} tools`}
              </button>
              <button type="button" onClick={() => setDialog({ kind: "skills", agent: a })} className="inline-flex items-center gap-1 rounded-md border px-2 py-0.5 hover:bg-muted">
                <BookOpen className="size-3" /> {a.skills.length} own skill{a.skills.length === 1 ? "" : "s"}{a.shared_skills ? ` + ${a.shared_skills} shared` : ""}
              </button>
              <button type="button" onClick={() => setDialog({ kind: "knowledge", agent: a })} className="inline-flex items-center gap-1 rounded-md border px-2 py-0.5 hover:bg-muted" data-testid={`knowledge-${a.key}`}>
                <BookText className="size-3" /> {a.knowledge} knowledge doc{a.knowledge === 1 ? "" : "s"}{a.shared_knowledge ? ` + ${a.shared_knowledge} shared` : ""}
              </button>
              <span className="inline-flex items-center rounded-md border px-2 py-0.5 text-muted-foreground">{a.rounds} reasoning round{a.rounds === 1 ? "" : "s"}</span>
            </div>
            {manage && (
              <div className="mt-auto flex gap-1 pt-3">
                <Button variant="ghost" size="sm" className="h-7 text-xs" asChild disabled={!a.enabled}><Link href={`/ai/copilot?mode=${MODE_KEY[a.key]}`}><MessageSquare className="size-3" /> Ask</Link></Button>
                <Button variant="ghost" size="sm" className="h-7 text-xs" onClick={() => setDialog({ kind: "persona", agent: a })}><Pencil className="size-3" /> Persona & rounds</Button>
                {a.customized && <Button variant="ghost" size="sm" className="h-7 text-xs text-muted-foreground" disabled={save.isPending}
                  onClick={() => save.mutate({ a, patch: { persona: null, tools: null, rounds: null } })}><RotateCcw className="size-3" /> Reset to default</Button>}
              </div>
            )}
          </section>
        ))}
      </div>
      <p className="mt-4 text-[11px] text-subtle">Automation agents that run without a question (alert triage, enrichment, investigation in the background) are on <Link href="/ai/settings?tab=workforce" className="text-primary hover:underline">Agent Workforce</Link>.</p>

      {dialog?.kind === "tools" && <ToolsDialog agent={dialog.agent} readOnly={!manage} onClose={() => setDialog(null)} onSave={(tools) => save.mutateAsync({ a: dialog.agent, patch: { tools } })} />}
      {dialog?.kind === "skills" && <SkillsDialog agent={dialog.agent} readOnly={!can("skills.manage")} onClose={() => setDialog(null)} />}
      {dialog?.kind === "knowledge" && <KnowledgeDialog agent={dialog.agent.key} agentName={dialog.agent.name} manage={manage} onClose={() => setDialog(null)} />}
      {library && <KnowledgeDialog agent={null} manage={manage} onClose={() => setLibrary(false)} />}
      {dialog?.kind === "persona" && <PersonaDialog agent={dialog.agent} onClose={() => setDialog(null)} onSave={(persona, rounds) => save.mutateAsync({ a: dialog.agent, patch: { persona, rounds } })} />}
    </>
  )
}

function ToolsDialog({ agent, readOnly, onClose, onSave }: { agent: Agent; readOnly: boolean; onClose: () => void; onSave: (tools: string[] | null) => Promise<unknown> }) {
  const q = useQuery({ queryKey: ["copilot", "tool-catalog"], queryFn: () => api<Tool[]>("/copilot/agents/tools") })
  const [sel, setSel] = useState<Set<string> | null>(null)
  const [search, setSearch] = useState("")
  const [busy, setBusy] = useState(false)
  const all = useMemo(() => q.data ?? [], [q.data])
  const selected = sel ?? new Set(agent.tools ?? all.map((t) => t.name))
  const groups = useMemo(() => {
    const s = search.toLowerCase()
    const m = new Map<string, Tool[]>()
    for (const t of all) if (!s || `${t.name} ${t.title} ${t.description}`.toLowerCase().includes(s)) m.set(t.group, [...(m.get(t.group) ?? []), t])
    return [...m.entries()].sort((a, b) => a[0].localeCompare(b[0]))
  }, [all, search])
  const flip = (names: string[], on: boolean) => { const n = new Set(selected); names.forEach((x) => on ? n.add(x) : n.delete(x)); setSel(n) }
  return (
    <Dialog open onOpenChange={(o) => !o && !busy && onClose()}>
      <DialogContent className="sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>Tools · {agent.name}</DialogTitle>
          <DialogDescription>{selected.size} of {all.length} tools selected. Read-only tools only; each still runs with the permissions of the analyst who asked.</DialogDescription>
        </DialogHeader>
        <div className="flex items-center gap-2">
          <div className="relative flex-1"><Search className="absolute top-2 left-2 size-3.5 text-subtle" /><Input className="h-8 pl-7 text-xs" placeholder="Search tools…" value={search} onChange={(e) => setSearch(e.target.value)} /></div>
          {!readOnly && <><Button variant="outline" size="sm" className="h-8 text-xs" onClick={() => flip(all.map((t) => t.name), true)}>Select all</Button><Button variant="outline" size="sm" className="h-8 text-xs" onClick={() => setSel(new Set())}>Deselect all</Button></>}
        </div>
        <div className="max-h-[50vh] space-y-3 overflow-y-auto pr-1">
          {q.isPending ? <LoadingState /> : groups.map(([g, tools]) => {
            const on = tools.filter((t) => selected.has(t.name)).length
            return (
              <fieldset key={g}>
                <legend className="mb-1 flex w-full items-center gap-2 text-xs font-medium">{g} <span className="font-mono text-[10px] text-subtle">{on}/{tools.length}</span>
                  {!readOnly && <button type="button" className="ml-auto text-[11px] font-normal text-primary hover:underline" onClick={() => flip(tools.map((t) => t.name), on < tools.length)}>{on < tools.length ? "Select all" : "Deselect"}</button>}
                </legend>
                <div className="grid gap-x-4 gap-y-1 sm:grid-cols-2">
                  {tools.map((t) => (
                    <label key={t.name} className="flex items-start gap-2 rounded px-1 py-0.5 text-xs hover:bg-muted/50" title={t.description}>
                      <Checkbox checked={selected.has(t.name)} disabled={readOnly} onCheckedChange={(v) => flip([t.name], v === true)} className="mt-0.5" />
                      <span className="min-w-0"><span className="block truncate font-mono text-[11px]">{t.name}</span><span className="block truncate text-[11px] text-subtle">{t.title}</span></span>
                    </label>
                  ))}
                </div>
              </fieldset>
            )
          })}
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={onClose} disabled={busy}>{readOnly ? "Close" : "Cancel"}</Button>
          {!readOnly && <Button disabled={busy || selected.size === 0} onClick={async () => {
            setBusy(true)
            try { await onSave(selected.size === all.length ? null : [...selected]); toast.success("Tools saved"); onClose() } catch { /* toast shown */ } finally { setBusy(false) }
          }}>{busy && <Loader2 className="size-4 animate-spin" />} Save tools ({selected.size})</Button>}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function SkillsDialog({ agent, readOnly, onClose }: { agent: Agent; readOnly: boolean; onClose: () => void }) {
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ["copilot", "agent-skills", agent.key], queryFn: () => api<SkillRow[]>(`/copilot/agents/${agent.key}/skills`) })
  const [sel, setSel] = useState<Set<string> | null>(null)
  const [search, setSearch] = useState("")
  const [errors, setErrors] = useState<string[] | null>(null)
  const rows = (q.data ?? [])
    .filter((s) => !search || `${s.name} ${s.description} ${s.tags.join(" ")}`.toLowerCase().includes(search.toLowerCase()))
    .sort((a, b) => Number(b.assigned) - Number(a.assigned) || a.name.localeCompare(b.name))
  const selected = sel ?? new Set((q.data ?? []).filter((s) => s.assigned).map((s) => s.key))
  const save = useMutation({
    mutationFn: () => api(`/copilot/agents/${agent.key}/skills`, { method: "PUT", body: { skill_keys: [...selected] } }),
    onSuccess: () => { toast.success("Skills assigned"); void qc.invalidateQueries({ queryKey: ["copilot"] }); onClose() },
    onError: (e) => setErrors(errorLines(e)),
  })
  return (
    <Dialog open onOpenChange={(o) => !o && !save.isPending && onClose()}>
      <DialogContent className="sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>Skills · {agent.name}</DialogTitle>
          <DialogDescription>{selected.size} assigned. The agent applies the methodology of the assigned SKILL.md skills that fit the question (plus skills shared with every agent).</DialogDescription>
        </DialogHeader>
        <div className="relative"><Search className="absolute top-2 left-2 size-3.5 text-subtle" /><Input className="h-8 pl-7 text-xs" placeholder="Search skills…" value={search} onChange={(e) => setSearch(e.target.value)} /></div>
        <ul className="max-h-[50vh] space-y-1.5 overflow-y-auto pr-1">
          {q.isPending ? <LoadingState /> : rows.length === 0 ? <li className="py-6 text-center text-xs text-muted-foreground">No instruction skills installed. Add them in <Link href="/ai/settings?tab=skills" className="text-primary hover:underline">AI Skills</Link> or the marketplace.</li> : rows.map((s) => (
            <li key={s.key}>
              <label className={cn("flex items-start gap-2 rounded-md border px-3 py-2 text-xs", selected.has(s.key) ? "border-primary/50 bg-primary/5" : "hover:bg-muted/40")}>
                <Checkbox className="mt-0.5" checked={selected.has(s.key)} disabled={readOnly} onCheckedChange={(v) => { const n = new Set(selected); if (v === true) n.add(s.key); else n.delete(s.key); setSel(n) }} />
                <span className="min-w-0 flex-1">
                  <span className="flex flex-wrap items-center gap-1.5"><span className="font-medium">{s.name}</span><span className="font-mono text-[10px] text-subtle">v{s.version}</span>{!s.enabled && <Badge variant="planned">disabled</Badge>}{s.shared && <Badge variant="outline" className="text-[10px]">shared with all agents</Badge>}</span>
                  <span className="mt-0.5 line-clamp-2 block text-muted-foreground">{s.description}</span>
                  {s.tags.length > 0 && <span className="mt-1 flex flex-wrap gap-1">{s.tags.slice(0, 6).map((t) => <span key={t} className="rounded bg-muted px-1 text-[10px] text-subtle">{t}</span>)}</span>}
                </span>
              </label>
            </li>
          ))}
        </ul>
        <FormError lines={errors} />
        <DialogFooter>
          <Button variant="outline" onClick={onClose} disabled={save.isPending}>{readOnly ? "Close" : "Cancel"}</Button>
          {!readOnly && <Button onClick={() => save.mutate()} disabled={save.isPending || !q.data?.length}>{save.isPending && <Loader2 className="size-4 animate-spin" />} Assign {selected.size} skill{selected.size === 1 ? "" : "s"}</Button>}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function PersonaDialog({ agent, onClose, onSave }: { agent: Agent; onClose: () => void; onSave: (persona: string | null, rounds: number | null) => Promise<unknown> }) {
  const [persona, setPersona] = useState(agent.persona)
  const [rounds, setRounds] = useState(agent.rounds)
  const [busy, setBusy] = useState(false)
  return (
    <Dialog open onOpenChange={(o) => !o && !busy && onClose()}>
      <DialogContent className="sm:max-w-xl">
        <DialogHeader>
          <DialogTitle>Persona · {agent.name}</DialogTitle>
          <DialogDescription>How the agent thinks and what it focuses on. The safety rules (read-only tools, evidence only, cite results, never take actions) always apply on top and cannot be changed here.</DialogDescription>
        </DialogHeader>
        <Textarea rows={7} value={persona} onChange={(e) => setPersona(e.target.value)} aria-label="Persona" className="text-xs" />
        <div className="flex items-center gap-3 text-xs">
          <span>Reasoning rounds</span>
          <div className="flex rounded-md border p-0.5" role="radiogroup" aria-label="Reasoning rounds">
            {[1, 2, 3, 4, 5, 6].map((n) => <button key={n} type="button" role="radio" aria-checked={rounds === n} onClick={() => setRounds(n)} className={cn("rounded px-2 py-0.5", rounds === n ? "bg-primary text-primary-foreground" : "text-muted-foreground hover:bg-muted")}>{n}</button>)}
          </div>
          <span className="text-subtle">default {agent.default_rounds}; each round is one AI call</span>
        </div>
        <DialogFooter>
          <Button variant="ghost" className="mr-auto" onClick={() => { setPersona(agent.default_persona); setRounds(agent.default_rounds) }}><RotateCcw className="size-3.5" /> Default</Button>
          <Button variant="outline" onClick={onClose} disabled={busy}>Cancel</Button>
          <Button disabled={busy || persona.trim().length < 20} onClick={async () => {
            setBusy(true)
            try { await onSave(persona.trim() === agent.default_persona ? null : persona.trim(), rounds === agent.default_rounds ? null : rounds); toast.success("Persona saved"); onClose() } catch { /* toast shown */ } finally { setBusy(false) }
          }}>{busy && <Loader2 className="size-4 animate-spin" />} Save</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
