"use client"

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import Link from "next/link"
import { usePathname } from "next/navigation"
import { ExternalLink, Loader2, MessageSquarePlus, Send, Sparkles, X } from "lucide-react"
import { useEffect, useState, useSyncExternalStore } from "react"

import { Answer, type CopilotMsg } from "@/app/(app)/ai/copilot/copilot-view"
import { Button } from "@/components/ui/button"
import { Textarea } from "@/components/ui/textarea"
import { api } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import { toastError } from "@/lib/hooks"

const KEY = "vexora.copilot.quick"
const EVENT = "vexora:copilot-quick"
let memory: string | null = null

function readConv(): string | null {
  try {
    return window.sessionStorage.getItem(KEY) ?? memory
  } catch {
    return memory
  }
}

function subscribe(onChange: () => void) {
  window.addEventListener(EVENT, onChange)
  return () => window.removeEventListener(EVENT, onChange)
}

function setConv(id: string | null) {
  memory = id
  try {
    if (id) window.sessionStorage.setItem(KEY, id)
    else window.sessionStorage.removeItem(KEY)
  } catch {
    // per-tab convenience only
  }
  window.dispatchEvent(new Event(EVENT))
}

const SUGGESTIONS: Record<string, string[]> = {
  alerts: ["Analyse this alert", "Show the timeline around this alert", "Is the source IP of this alert malicious?"],
  incidents: ["Summarise this incident", "What should we do next on this incident?"],
  investigations: ["Summarise this investigation", "Show the timeline of this investigation"],
  default: ["What happened in the last 24 hours?", "Are all integrations healthy?", "Which vulnerabilities should we fix first?"],
}

/** Floating "Ask Copilot" button (Ctrl/⌘+J) with a side panel; history is the AI Copilot's. */
export function QuickCopilot() {
  const { can } = useAuth()
  const pathname = usePathname()
  const qc = useQueryClient()
  const [open, setOpen] = useState(false)
  const [question, setQuestion] = useState("")
  const [pending, setPending] = useState<string | null>(null)
  const conv = useSyncExternalStore(subscribe, readConv, () => null)
  const allowed = can("ai.execute") && pathname !== "/ai/copilot"

  useEffect(() => {
    if (!allowed) return
    const onKey = (e: KeyboardEvent) => {
      if (e.key.toLowerCase() === "j" && (e.metaKey || e.ctrlKey)) {
        e.preventDefault()
        setOpen((o) => !o)
      } else if (e.key === "Escape") {
        setOpen(false)
      }
    }
    window.addEventListener("keydown", onKey)
    return () => window.removeEventListener("keydown", onKey)
  }, [allowed])

  const thread = useQuery({
    queryKey: ["copilot", "conv", conv],
    queryFn: () => api<{ id: string; title: string; messages: CopilotMsg[] }>(`/copilot/conversations/${conv}`),
    enabled: open && !!conv,
    retry: false,
  })
  const ask = useMutation({
    mutationFn: (q: string) => api<{ conversation: { id: string } }>("/copilot/ask", { method: "POST", body: { question: q, conversation_id: conv, page: pathname } }),
    onMutate: (q) => { setPending(q); setQuestion("") },
    onSuccess: (r) => { setConv(r.conversation.id); void qc.invalidateQueries({ queryKey: ["copilot"] }) },
    onError: (e, q) => { setQuestion(q); toastError(e) },
    onSettled: () => setPending(null),
  })
  const send = (q: string) => { if (q.trim().length >= 2 && !ask.isPending) ask.mutate(q.trim()) }
  if (!allowed) return null

  const section = pathname.split("/")[1]
  const detail = /^\/(alerts|incidents|investigations)\/[0-9a-f-]{36}$/.test(pathname)
  const ideas = detail ? SUGGESTIONS[section] : SUGGESTIONS.default
  const messages = thread.isError ? [] : thread.data?.messages ?? []

  return (
    <>
      {!open && (
        <button type="button" onClick={() => setOpen(true)} data-testid="ask-copilot"
          className="fixed right-5 bottom-5 z-40 flex items-center gap-2 rounded-full bg-primary px-4 py-2.5 text-sm font-medium text-primary-foreground shadow-lg transition hover:brightness-110 focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none">
          <Sparkles className="size-4" /> Ask Copilot
          <kbd className="rounded bg-black/20 px-1.5 py-0.5 font-mono text-[10px]">Ctrl J</kbd>
        </button>
      )}
      {open && (
        <aside role="complementary" aria-label="AI Copilot" data-testid="quick-copilot"
          className="fixed inset-y-0 right-0 z-40 flex w-full flex-col border-l bg-popover text-sm shadow-2xl sm:w-[420px]">
          <div className="flex flex-col gap-1.5 border-b p-3">
            <div className="flex items-center gap-2">
              <h2 className="flex flex-1 items-center gap-2 font-semibold"><Sparkles className="size-4 text-primary" /> AI Copilot</h2>
              <Button size="icon-xs" variant="ghost" aria-label="Close copilot" onClick={() => setOpen(false)}><X className="size-4" /></Button>
            </div>
            <p className="text-xs text-muted-foreground">Read-only answers from your data and enabled skills. Saved in AI Copilot.</p>
            <div className="flex gap-2">
              <Button size="xs" variant="outline" onClick={() => setConv(null)}><MessageSquarePlus className="size-3.5" /> New</Button>
              {conv && <Button size="xs" variant="ghost" asChild><Link href={`/ai/copilot?c=${conv}`} onClick={() => setOpen(false)}><ExternalLink className="size-3.5" /> Open in AI Copilot</Link></Button>}
            </div>
          </div>
          <div className="flex flex-1 flex-col gap-3 overflow-y-auto p-3">
            {messages.length === 0 && !pending && (
              <div className="flex flex-col gap-2 text-xs text-muted-foreground">
                {detail && <p>Ask about the {section.replace(/s$/, "")} on this page: the copilot knows which one you are viewing.</p>}
                <div className="flex flex-wrap gap-1.5">{ideas.map((s) => <button key={s} type="button" className="rounded-full border px-2.5 py-1 hover:bg-muted" onClick={() => send(s)}>{s}</button>)}</div>
              </div>
            )}
            {messages.map((m) => m.role === "user"
              ? <p key={m.id} className="max-w-[85%] self-end rounded-lg bg-secondary px-3 py-2 text-sm whitespace-pre-wrap">{m.content}</p>
              : <Answer key={m.id} m={m} onAsk={send} />)}
            {pending && (
              <>
                <p className="max-w-[85%] self-end rounded-lg bg-secondary px-3 py-2 text-sm whitespace-pre-wrap">{pending}</p>
                <p className="flex items-center gap-2 text-xs text-muted-foreground"><Loader2 className="size-4 animate-spin" /> Running tools and writing the answer…</p>
              </>
            )}
          </div>
          <form className="flex gap-2 border-t p-3" onSubmit={(e) => { e.preventDefault(); send(question) }}>
            <Textarea aria-label="Ask Copilot" rows={2} className="min-h-0 flex-1 resize-none" placeholder="Ask about this page or your environment…" value={question}
              onChange={(e) => setQuestion(e.target.value)}
              onKeyDown={(e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); send(question) } }} />
            <Button type="submit" disabled={ask.isPending || question.trim().length < 2} aria-label="Send question"><Send className="size-4" /></Button>
          </form>
        </aside>
      )}
    </>
  )
}
