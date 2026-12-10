"use client"

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { useState } from "react"
import { BookText, Loader2, Plus, Search, Trash2, Unlink } from "lucide-react"
import { toast } from "sonner"

import { FormError } from "@/components/auth/form-bits"
import { ConfirmDialog } from "@/components/common/confirm-dialog"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { ErrorState, LoadingState } from "@/components/ui/states"
import { Switch } from "@/components/ui/switch"
import { Textarea } from "@/components/ui/textarea"
import { api, errorLines } from "@/lib/api"
import { formatRelative } from "@/lib/format"
import { cn } from "@/lib/utils"

export interface KnowledgeDoc { id: string; title: string; source: string; filename: string | null; agents: string[]; tags: string[]; enabled: boolean; chars: number; chunks: number; created_at: string; last_used_at: string | null }
interface Hit { document: string; document_id: string; section: string | null; passage: string; score: number }

export const KB_AGENTS: [string, string][] = [["triage", "L1 Triage"], ["investigator", "L2 Investigator"], ["responder", "L2 Responder"], ["intel", "L2 Intel"], ["hunter", "L3 Hunter"]]
const LABEL = Object.fromEntries(KB_AGENTS)

/** Knowledge of one agent (its own documents + shared ones), or the whole library (agent = null). */
export function KnowledgeDialog({ agent, agentName, manage, onClose }: { agent: string | null; agentName?: string; manage: boolean; onClose: () => void }) {
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ["knowledge", agent ?? "all"], queryFn: () => api<KnowledgeDoc[]>("/knowledge", { query: { agent: agent ?? undefined } }) })
  const [adding, setAdding] = useState(false)
  const [del, setDel] = useState<KnowledgeDoc | null>(null)
  const refresh = () => { void qc.invalidateQueries({ queryKey: ["knowledge"] }); void qc.invalidateQueries({ queryKey: ["copilot", "hub"] }) }
  const patch = useMutation({
    mutationFn: ({ d, body }: { d: KnowledgeDoc; body: Partial<KnowledgeDoc> }) => api(`/knowledge/${d.id}`, { method: "PATCH", body }),
    onSuccess: refresh,
    onError: (e) => toast.error(errorLines(e).join("; ")),
  })
  const remove = useMutation({
    mutationFn: (d: KnowledgeDoc) => api(`/knowledge/${d.id}`, { method: "DELETE" }),
    onSuccess: () => { setDel(null); toast.success("Document deleted"); refresh() },
  })
  const own = (q.data ?? []).filter((d) => d.agents.length > 0)
  const shared = (q.data ?? []).filter((d) => d.agents.length === 0)
  const row = (d: KnowledgeDoc) => (
    <li key={d.id} className={cn("flex items-start gap-3 py-2", !d.enabled && "opacity-60")}>
      <div className="min-w-0 flex-1">
        <p className="text-xs font-medium">{d.title} <Badge variant="outline" className="ml-1 text-[9px] uppercase">{d.source}</Badge></p>
        <p className="text-[11px] text-subtle">{d.chunks} passages · {(d.chars / 1000).toFixed(1)}k chars · used {d.last_used_at ? formatRelative(d.last_used_at) : "never"}
          {agent === null && <> · {d.agents.length === 0 ? "all agents" : d.agents.map((a) => LABEL[a] ?? a).join(", ")}</>}
          {agent !== null && d.agents.length > 1 && <> · also {d.agents.filter((a) => a !== agent).map((a) => LABEL[a] ?? a).join(", ")}</>}</p>
      </div>
      <Switch checked={d.enabled} disabled={!manage || patch.isPending} onCheckedChange={(v) => patch.mutate({ d, body: { enabled: v } })} aria-label={`Enable ${d.title}`} />
      {manage && agent !== null && d.agents.length > 1 && (
        <button type="button" title={`Remove from ${agentName}`} aria-label={`Remove ${d.title} from ${agentName}`} onClick={() => patch.mutate({ d, body: { agents: d.agents.filter((a) => a !== agent) } })}><Unlink className="size-3.5 text-muted-foreground hover:text-foreground" /></button>
      )}
      {manage && (agent === null || d.agents.length <= 1) && (
        <button type="button" aria-label={`Delete ${d.title}`} onClick={() => setDel(d)}><Trash2 className="size-3.5 text-muted-foreground hover:text-sev-critical" /></button>
      )}
    </li>
  )
  return (
    <Dialog open onOpenChange={(o) => !o && !adding && onClose()}>
      <DialogContent className="max-h-[88vh] overflow-y-auto sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>{agent ? `Knowledge base · ${agentName}` : "Knowledge library"}</DialogTitle>
          <DialogDescription>{agent
            ? "SOPs, runbooks and notes this agent searches before anything else and cites as evidence. Its own documents plus the ones shared with every agent."
            : "Every knowledge document. Documents without agents are shared with the whole team; the others are searched only by the agents they are assigned to."}</DialogDescription>
        </DialogHeader>
        <SearchBox agent={agent} />
        {q.isPending ? <LoadingState /> : q.isError ? <ErrorState error={q.error} onRetry={() => void q.refetch()} /> : q.data.length === 0 ? (
          <div className="rounded-lg border border-dashed px-4 py-8 text-center">
            <BookText className="mx-auto size-6 text-subtle" />
            <p className="mt-2 text-sm font-medium">No knowledge yet</p>
            <p className="text-xs text-muted-foreground">Add an escalation matrix, an incident runbook or a list of critical assets.</p>
          </div>
        ) : agent === null ? <ul className="divide-y" data-testid="knowledge-docs">{q.data.map(row)}</ul> : (
          <div className="grid gap-3" data-testid="knowledge-docs">
            <div><p className="text-[11px] font-medium text-muted-foreground">This agent ({own.length})</p>
              {own.length ? <ul className="divide-y">{own.map(row)}</ul> : <p className="py-1 text-xs text-subtle">No documents of its own.</p>}</div>
            <div><p className="text-[11px] font-medium text-muted-foreground">Shared with all agents ({shared.length})</p>
              {shared.length ? <ul className="divide-y">{shared.map(row)}</ul> : <p className="py-1 text-xs text-subtle">None.</p>}</div>
          </div>
        )}
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>Close</Button>
          {manage && <Button onClick={() => setAdding(true)}><Plus className="size-3.5" /> Add document</Button>}
        </DialogFooter>
        {adding && <AddDocument initialAgents={agent ? [agent] : []} onClose={() => setAdding(false)} onAdded={refresh} />}
        <ConfirmDialog open={del !== null} onOpenChange={(o) => !o && setDel(null)} title="Delete document" destructive confirmLabel="Delete"
          description={<>No agent will use <b>{del?.title}</b> any more. Past answers that cited it are kept.</>}
          onConfirm={async () => { if (del) await remove.mutateAsync(del) }} />
      </DialogContent>
    </Dialog>
  )
}

function SearchBox({ agent }: { agent: string | null }) {
  const [q, setQ] = useState("")
  const s = useMutation({ mutationFn: () => api<Hit[]>("/knowledge/search", { query: { q, agent: agent ?? undefined } }) })
  return (
    <section className="rounded-md border bg-muted/20 p-2.5">
      <form className="flex gap-2" onSubmit={(e) => { e.preventDefault(); if (q.trim().length >= 2) s.mutate() }}>
        <div className="relative flex-1"><Search className="absolute top-2 left-2.5 size-3.5 text-subtle" />
          <Input aria-label="Test a search" className="h-8 pl-8 text-xs" placeholder={agent ? "Test what this agent would find, e.g. 'ransomware escalation contacts'" : "Test a search across all documents"} value={q} onChange={(e) => setQ(e.target.value)} /></div>
        <Button size="sm" type="submit" variant="outline" className="h-8" disabled={s.isPending || q.trim().length < 2}>{s.isPending ? <Loader2 className="size-3.5 animate-spin" /> : "Search"}</Button>
      </form>
      {s.data && (s.data.length === 0 ? <p className="mt-2 text-xs text-muted-foreground">No passage matches.</p> : (
        <ol className="mt-2 flex flex-col gap-1.5 text-xs" data-testid="knowledge-hits">
          {s.data.map((h, i) => (
            <li key={i} className="rounded border bg-background p-2"><p className="font-medium">{h.document}{h.section && <span className="text-muted-foreground"> · {h.section}</span>}</p>
              <p className="mt-0.5 line-clamp-3 whitespace-pre-wrap text-muted-foreground">{h.passage}</p></li>
          ))}
        </ol>
      ))}
    </section>
  )
}

function AddDocument({ initialAgents, onClose, onAdded }: { initialAgents: string[]; onClose: () => void; onAdded: () => void }) {
  const [title, setTitle] = useState("")
  const [mode, setMode] = useState<"file" | "paste">("file")
  const [file, setFile] = useState<File | null>(null)
  const [text, setText] = useState("")
  const [agents, setAgents] = useState<string[]>(initialAgents)
  const [tags, setTags] = useState("")
  const [errors, setErrors] = useState<string[] | null>(null)
  const save = useMutation({
    mutationFn: () => {
      const f = new FormData()
      f.set("title", title); f.set("agents", agents.join(",")); f.set("tags", tags)
      if (mode === "file" && file) f.set("file", file); else f.set("text", text)
      return api<KnowledgeDoc>("/knowledge", { method: "POST", body: f })
    },
    onSuccess: (d) => { toast.success(`Added: ${d.chunks} passages indexed`); onAdded(); onClose() },
    onError: (e) => setErrors(errorLines(e)),
  })
  return (
    <Dialog open onOpenChange={(o) => !o && !save.isPending && onClose()}>
      <DialogContent className="sm:max-w-xl">
        <DialogHeader><DialogTitle>Add a document</DialogTitle>
          <DialogDescription>Markdown, text or PDF (with a text layer; scanned images are not read). Headings become sections the agents can cite.</DialogDescription></DialogHeader>
        <div className="grid gap-1"><Label htmlFor="kt">Title</Label><Input id="kt" value={title} onChange={(e) => setTitle(e.target.value)} placeholder="e.g. Ransomware response runbook" /></div>
        <div className="flex self-start rounded-md border p-0.5 text-xs" role="tablist">
          {([["file", "Upload file"], ["paste", "Paste text"]] as const).map(([k, l]) => <button key={k} type="button" role="tab" aria-selected={mode === k} onClick={() => setMode(k)} className={mode === k ? "rounded bg-secondary px-3 py-1 font-medium" : "rounded px-3 py-1 text-muted-foreground"}>{l}</button>)}
        </div>
        {mode === "file"
          ? <input aria-label="Document file" type="file" accept=".md,.markdown,.txt,.pdf" className="text-xs" onChange={(e) => { const f = e.target.files?.[0] ?? null; setFile(f); if (f && !title) setTitle(f.name.replace(/\.[^.]+$/, "")) }} />
          : <Textarea aria-label="Document text" rows={8} className="text-xs" value={text} onChange={(e) => setText(e.target.value)} placeholder={"# Escalation matrix\n\nP1 incidents: call the CISO on duty …"} />}
        <fieldset className="text-xs"><legend className="mb-1 font-medium">Which agents use it <span className="font-normal text-subtle">(none selected = shared with all)</span></legend>
          <div className="flex flex-wrap gap-x-4 gap-y-1">{KB_AGENTS.map(([k, l]) => <label key={k} className="flex items-center gap-1.5"><input type="checkbox" checked={agents.includes(k)} onChange={(e) => setAgents(e.target.checked ? [...agents, k] : agents.filter((x) => x !== k))} />{l}</label>)}</div>
        </fieldset>
        <div className="grid gap-1"><Label htmlFor="ktags" className="text-xs">Tags <span className="font-normal text-subtle">(comma separated)</span></Label><Input id="ktags" className="h-8 text-xs" value={tags} onChange={(e) => setTags(e.target.value)} placeholder="ransomware, escalation" /></div>
        <FormError lines={errors} />
        <DialogFooter>
          <Button variant="outline" onClick={onClose} disabled={save.isPending}>Cancel</Button>
          <Button onClick={() => save.mutate()} disabled={save.isPending || title.trim().length < 3 || (mode === "file" ? !file : text.trim().length < 40)}>{save.isPending && <Loader2 className="size-4 animate-spin" />} Add</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
