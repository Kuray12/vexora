"use client"

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Bot, CircleDashed, Loader2 } from "lucide-react"
import { useState } from "react"
import { toast } from "sonner"

import { Field } from "@/components/auth/form-bits"
import { PageHeader } from "@/components/layout/page-header"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet"
import { ErrorState, LoadingState } from "@/components/ui/states"
import { Switch } from "@/components/ui/switch"
import { api } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import { formatRelative } from "@/lib/format"
import { toastError } from "@/lib/hooks"
import type { Agent } from "@/lib/orchestration"

function Readiness({ a }: { a: Agent }) {
  if (!a.enabled) return <Badge variant="info">Disabled</Badge>
  if (a.ready) return <Badge variant="success">Ready{a.spec.deterministic_mode ? " · rule-based" : ""}</Badge>
  return <Badge variant="warning">Blocked by dependency</Badge>
}

export function AgentsView() {
  const q = useQuery({ queryKey: ["agents"], queryFn: () => api<Agent[]>("/agents"), refetchInterval: 15_000 })
  const [selected, setSelected] = useState<string | null>(null)
  const agent = q.data?.find((a) => a.key === selected) ?? null

  return (
    <>
      <PageHeader
        title="Agent Workforce"
        description="Specialised agents run only when the orchestrator assigns them a task, within their tool allowlist and limits. Statistics cover the last 7 days of real executions."
      />
      {q.isPending ? <LoadingState /> : q.isError ? <ErrorState error={q.error} onRetry={() => void q.refetch()} /> : (
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
          {q.data.map((a) => (
            <button key={a.key} type="button" onClick={() => setSelected(a.key)}
              className="flex flex-col gap-3 rounded-lg border bg-card p-4 text-left transition-colors hover:border-border-strong">
              <div className="flex items-start gap-3">
                <div className="flex size-8 shrink-0 items-center justify-center rounded-md border bg-muted"><Bot className="size-4 text-muted-foreground" /></div>
                <div className="min-w-0 flex-1">
                  <p className="flex flex-wrap items-center gap-2 text-sm font-medium">{a.name} <span className="font-mono text-[10px] text-subtle">v{a.version}</span></p>
                  <p className="line-clamp-2 text-xs text-muted-foreground">{a.description}</p>
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-1.5"><Readiness a={a} />
                {a.missing_dependencies.map((d) => <Badge key={d.key} variant="planned">{d.key}</Badge>)}</div>
              <dl className="grid grid-cols-4 gap-2 border-t pt-3 text-[11px]">
                <div><dt className="text-subtle">Runs</dt><dd className="tabular text-sm font-medium">{a.stats.executions}</dd></div>
                <div><dt className="text-subtle">Success</dt><dd className="tabular text-sm font-medium">{a.stats.success_rate === null ? "—" : `${Math.round(a.stats.success_rate * 100)}%`}</dd></div>
                <div><dt className="text-subtle">Avg time</dt><dd className="tabular text-sm font-medium">{a.stats.avg_duration_seconds === null ? "—" : `${a.stats.avg_duration_seconds}s`}</dd></div>
                <div><dt className="text-subtle">Active</dt><dd className="tabular text-sm font-medium">{a.stats.active_tasks}</dd></div>
              </dl>
            </button>
          ))}
        </div>
      )}
      <Sheet open={agent !== null} onOpenChange={(o) => !o && setSelected(null)}>
        <SheetContent className="w-full gap-0 overflow-y-auto sm:max-w-lg">
          {agent && <AgentDetail key={agent.key} agent={agent} />}
        </SheetContent>
      </Sheet>
    </>
  )
}

function List({ title, items, mono }: { title: string; items: string[]; mono?: boolean }) {
  return (
    <div>
      <p className="mb-1 text-[11px] font-semibold uppercase tracking-wide text-subtle">{title}</p>
      <div className="flex flex-wrap gap-1">
        {items.length === 0 ? <span className="text-xs text-subtle">none</span> : items.map((i) => (
          <Badge key={i} variant="secondary" className={mono ? "font-mono" : ""}>{i}</Badge>
        ))}
      </div>
    </div>
  )
}

function AgentDetail({ agent: a }: { agent: Agent }) {
  const { can } = useAuth()
  const qc = useQueryClient()
  const editable = can("agents.manage")
  const [timeout, setTimeoutS] = useState(String(a.timeout_seconds))
  const [attempts, setAttempts] = useState(String(a.max_attempts))
  // what the server holds now: updated after every save (the sheet's agent prop is a snapshot)
  const [stored, setStored] = useState({ timeout: a.timeout_seconds, attempts: a.max_attempts })
  const save = useMutation({
    mutationFn: (body: object) => api<Agent>(`/agents/${a.key}`, { method: "PATCH", body }),
    onSuccess: (r) => {
      setStored({ timeout: r.timeout_seconds, attempts: r.max_attempts })
      void qc.invalidateQueries({ queryKey: ["agents"] })
      toast.success("Agent updated")
    },
    onError: (e) => toastError(e),
  })
  const dirty = Number(timeout) !== stored.timeout || Number(attempts) !== stored.attempts

  return (
    <>
      <SheetHeader className="border-b">
        <SheetTitle>{a.name}</SheetTitle>
        <SheetDescription>{a.description}</SheetDescription>
      </SheetHeader>
      <div className="flex flex-col gap-5 p-4 text-sm">
        <div className="flex flex-wrap items-center gap-2"><Readiness a={a} /><Badge variant="outline">Max autonomy tier {a.spec.max_autonomy_tier}</Badge>
          {a.stats.last_finished_at && <span className="text-xs text-subtle">last run {formatRelative(a.stats.last_finished_at)}</span>}</div>
        {a.missing_dependencies.length > 0 && (
          <div className="rounded-md border border-sev-medium/30 bg-sev-medium/10 px-3 py-2 text-xs">
            <p className="mb-1 font-medium text-sev-medium">Blocked until available:</p>
            <ul className="space-y-0.5">{a.missing_dependencies.map((d) => (
              <li key={d.key} className="flex items-center gap-1.5"><CircleDashed className="size-3" /> {d.label} <span className="text-subtle">({d.how_to_enable})</span></li>
            ))}</ul>
          </div>
        )}
        {a.spec.deterministic_mode && <p className="rounded-md border bg-muted/50 px-3 py-2 text-xs text-muted-foreground">{a.spec.deterministic_mode}</p>}
        {a.spec.note && <p className="text-xs text-muted-foreground">{a.spec.note}</p>}
        <div>
          <p className="mb-1 text-[11px] font-semibold uppercase tracking-wide text-subtle">Responsibilities</p>
          <ul className="list-disc space-y-0.5 pl-4 text-xs text-muted-foreground">{a.spec.responsibilities.map((r) => <li key={r}>{r}</li>)}</ul>
        </div>
        <List title="Task types" items={a.spec.task_types} mono />
        <List title="Skills" items={a.spec.skills} mono />
        <List title="Tool allowlist" items={a.spec.tools} mono />
        <List title="Output contract" items={a.spec.output_contract} />

        <div className="border-t pt-4">
          <p className="mb-3 text-[11px] font-semibold uppercase tracking-wide text-subtle">Execution limits</p>
          <div className="flex items-center justify-between rounded-md border px-3 py-2">
            <div><p className="text-[13px]">Agent enabled</p><p className="text-[11px] text-muted-foreground">Disabled agents are recorded as blocked when selected.</p></div>
            <Switch checked={a.enabled} disabled={!editable || save.isPending} aria-label="Agent enabled"
              onCheckedChange={(v) => save.mutate({ enabled: v })} />
          </div>
          <div className="mt-3 grid grid-cols-2 gap-3">
            <Field id="ag-timeout" label="Timeout (seconds)" hint="5–3600"><Input id="ag-timeout" type="number" min={5} max={3600} disabled={!editable} value={timeout} onChange={(e) => setTimeoutS(e.target.value)} /></Field>
            <Field id="ag-attempts" label="Max attempts" hint="1–5"><Input id="ag-attempts" type="number" min={1} max={5} disabled={!editable} value={attempts} onChange={(e) => setAttempts(e.target.value)} /></Field>
          </div>
          {editable && (
            <Button className="mt-3" disabled={!dirty || save.isPending}
              onClick={() => save.mutate({ timeout_seconds: Number(timeout), max_attempts: Number(attempts) })}>
              {save.isPending && <Loader2 className="size-4 animate-spin" />} Save limits
            </Button>
          )}
          <p className="mt-2 text-[11px] text-subtle">Limits apply to newly planned steps. Changes are audited.</p>
        </div>
      </div>
    </>
  )
}
