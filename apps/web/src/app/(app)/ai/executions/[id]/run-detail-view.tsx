"use client"

import { useQuery, useQueryClient } from "@tanstack/react-query"
import Link from "next/link"
import { useParams } from "next/navigation"
import { ArrowLeft, ChevronDown, Pause, Play, ShieldAlert, Square } from "lucide-react"
import { useState } from "react"
import { toast } from "sonner"

import { ConfirmDialog } from "@/components/common/confirm-dialog"
import { AIReport, type AIReportData } from "@/components/ai-intelligence/ai-report"
import type { AIStepOutput } from "@/components/ai-intelligence/orchestration/ai-output"
import { PageHeader } from "@/components/layout/page-header"
import { PriorityBadge, RunStatusBadge, StepStatusBadge } from "@/components/ai-intelligence/orchestration/status-badges"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Panel } from "@/components/ui/panel"
import { ErrorState, LoadingState } from "@/components/ui/states"
import { api } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import { formatDateTime, formatRelative } from "@/lib/format"
import { toastError } from "@/lib/hooks"
import type { RunDetail, RunStep } from "@/lib/orchestration"
import { cn } from "@/lib/utils"

const ACTIVE = new Set(["running", "paused"])

function duration(s: RunStep): string | null {
  if (!s.started_at || !s.finished_at) return null
  const ms = new Date(s.finished_at).getTime() - new Date(s.started_at).getTime()
  return ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(1)} s`
}

function StepCard({ step }: { step: RunStep }) {
  const [open, setOpen] = useState(false)
  const out = step.output as ({
    summary?: string; assessment?: string; method?: string; ai_used?: boolean; limitations?: string[]
    evidence?: { label: string; description: string; evidence_ids?: string[] }[]
    details?: { label: string; how_to_enable?: string; delivered_in?: string }[]
  } & AIStepOutput) | null
  return (
    <li className="relative pl-9">
      <span className={cn("absolute top-2.5 left-2 flex size-5 items-center justify-center rounded-full border bg-card font-mono text-[10px]",
        step.status === "succeeded" && "border-sev-low/50 text-sev-low",
        step.status === "blocked" && "border-sev-medium/50 text-sev-medium",
        step.status === "failed" && "border-sev-critical/50 text-sev-critical")}>{step.seq}</span>
      <div className="rounded-md border bg-card">
        <div className="flex flex-wrap items-center gap-2 px-3 py-2">
          <span className="text-[13px] font-medium">{step.agent_name}</span>
          <span className="font-mono text-[11px] text-muted-foreground">{step.task_type}</span>
          <StepStatusBadge status={step.status} />
          {step.depends_on.length > 0 && <span className="text-[11px] text-subtle">after #{step.depends_on.join(", #")}</span>}
          <span className="ml-auto text-[11px] text-subtle">
            attempt {step.attempts}/{step.max_attempts}{duration(step) ? ` · ${duration(step)}` : ""}
          </span>
        </div>
        <div className="space-y-1.5 border-t px-3 py-2 text-xs">
          <p><span className="text-subtle">Why selected: </span>{step.rationale}</p>
          {step.conditions.length > 0 && <p className="text-muted-foreground"><span className="text-subtle">Runs only if: </span>{step.conditions.join("; ")}</p>}
          {step.status_reason && <p className={step.status === "failed" ? "text-sev-critical" : "text-muted-foreground"}><span className="text-subtle">Outcome: </span>{step.status_reason}</p>}
          {out?.details && (
            <ul className="space-y-0.5">
              {out.details.map((d) => <li key={d.label} className="text-sev-medium">Missing: {d.label} <span className="text-subtle">({d.how_to_enable ?? d.delivered_in})</span></li>)}
            </ul>
          )}
          {out?.summary && <div className="pt-2"><AIReport d={out as AIReportData} /></div>}
          {step.output_redacted && <p className="text-muted-foreground">Output hidden: it contains data from a module you do not have permission to read.</p>}
          {step.output && (
            <button type="button" onClick={() => setOpen((o) => !o)} className="flex items-center gap-1 text-[11px] text-primary hover:underline">
              <ChevronDown className={cn("size-3 transition-transform", open && "rotate-180")} /> {open ? "Hide" : "Show"} raw output
            </button>
          )}
          {open && <pre className="overflow-x-auto rounded-sm border bg-muted p-2 font-mono text-[11px]">{JSON.stringify(step.output, null, 2)}</pre>}
        </div>
      </div>
    </li>
  )
}

export function RunDetailView() {
  const { id } = useParams<{ id: string }>()
  const { can } = useAuth()
  const qc = useQueryClient()
  const [confirm, setConfirm] = useState<"cancel" | null>(null)
  const q = useQuery({
    queryKey: ["orchestrator", "run", id],
    queryFn: () => api<RunDetail>(`/orchestrator/runs/${id}`),
    refetchInterval: (query) => (query.state.data && ACTIVE.has(query.state.data.status) ? 3_000 : false),
  })

  async function control(action: "cancel" | "pause" | "resume") {
    try {
      const r = await api<RunDetail>(`/orchestrator/runs/${id}/${action}`, { method: "POST" })
      qc.setQueryData(["orchestrator", "run", id], r)
      void qc.invalidateQueries({ queryKey: ["orchestrator", "runs"] })
      toast.success(`Run ${action === "cancel" ? "cancelled" : action === "pause" ? "paused" : "resumed"}`)
    } catch (e) {
      toastError(e)
      throw e
    }
  }

  if (q.isPending) return <LoadingState />
  if (q.isError) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />
  const r = q.data
  const manage = can("orchestrator.manage")

  return (
    <>
      <Button variant="ghost" size="sm" asChild className="mb-3 -ml-2 text-muted-foreground">
        <Link href="/ai/executions"><ArrowLeft className="size-3.5" /> Execution History</Link>
      </Button>
      <PageHeader
        title={r.title}
        description={<span className="font-mono text-xs">{r.id}</span>}
        meta={<span className="inline-flex flex-wrap gap-1"><PriorityBadge priority={r.priority} /><RunStatusBadge status={r.status} />{r.escalated && <Badge variant="critical"><ShieldAlert /> Escalated</Badge>}</span>}
        actions={manage && (
          <>
            {r.status === "running" && <Button variant="outline" onClick={() => void control("pause").catch(() => {})}><Pause className="size-4" /> Pause</Button>}
            {r.status === "paused" && <Button variant="outline" onClick={() => void control("resume").catch(() => {})}><Play className="size-4" /> Resume</Button>}
            {ACTIVE.has(r.status) && <Button variant="destructive" onClick={() => setConfirm("cancel")}><Square className="size-4" /> Cancel</Button>}
          </>
        )}
      />

      {(r.status_reason || r.escalation_reason) && (
        <div className="mb-5 space-y-1 rounded-md border bg-muted/50 px-3 py-2 text-xs">
          {r.escalation_reason && <p className="text-sev-critical">Escalation: {r.escalation_reason}</p>}
          {r.status_reason && <p className="text-muted-foreground">{r.status_reason}</p>}
        </div>
      )}

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_minmax(0,400px)]">
        <Panel title="Plan & execution" description={`${r.steps_done} of ${r.steps_total} steps finished`}>
          {r.steps.length === 0 ? <p className="text-sm text-muted-foreground">No steps were planned.</p> : (
            <ol className="relative space-y-3 before:absolute before:top-3 before:bottom-3 before:left-[17px] before:w-px before:bg-border">
              {r.steps.map((s) => <StepCard key={s.seq} step={s} />)}
            </ol>
          )}
        </Panel>

        <div className="flex flex-col gap-5">
          <Panel title="Classification" description={r.classification.score_kind}>
            <dl className="mb-3 grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-xs">
              <dt className="text-muted-foreground">Event class</dt><dd className="font-mono">{r.event_class}</dd>
              <dt className="text-muted-foreground">Priority</dt><dd>{r.priority} (score {r.priority_score})</dd>
              <dt className="text-muted-foreground">Trigger</dt><dd>{r.trigger_type === "manual" ? "Analyst request" : r.trigger_type} · {r.source}</dd>
              <dt className="text-muted-foreground">Created</dt><dd>{formatDateTime(r.created_at)}</dd>
              {r.finished_at && <><dt className="text-muted-foreground">Finished</dt><dd>{formatDateTime(r.finished_at)}</dd></>}
            </dl>
            <ul className="space-y-0.5 rounded-sm border bg-muted/50 p-2 font-mono text-[11px] text-muted-foreground">
              {r.classification.reasons.map((x) => <li key={x}>{x}</li>)}
            </ul>
          </Panel>

          <Panel title="Trigger facts" description={r.trigger_redacted ? "Title, references and entities hidden: they need the source module's read permission" : "Structured input · not verified against telemetry"}>
            <pre className="max-h-64 overflow-auto rounded-sm border bg-muted p-2 font-mono text-[11px]">{JSON.stringify(r.trigger, null, 2)}</pre>
          </Panel>

          <Panel title="Decision log" bodyClassName="p-0">
            <ol className="max-h-[520px] divide-y overflow-y-auto">
              {r.events.map((e) => (
                <li key={e.id} className="px-4 py-2 text-xs">
                  <div className="flex items-center gap-2">
                    <Badge variant="outline" className="font-mono">{e.kind}</Badge>
                    {e.step_seq !== null && <span className="text-subtle">#{e.step_seq}</span>}
                    <time className="ml-auto text-[11px] text-subtle" title={formatDateTime(e.occurred_at)}>{formatRelative(e.occurred_at)}</time>
                  </div>
                  <p className="mt-1 text-muted-foreground">{e.message}</p>
                </li>
              ))}
            </ol>
          </Panel>
        </div>
      </div>

      <ConfirmDialog open={confirm === "cancel"} onOpenChange={(o) => !o && setConfirm(null)}
        title="Cancel run" description="Pending steps are cancelled; a step already executing finishes but its result is discarded."
        confirmLabel="Cancel run" destructive onConfirm={() => control("cancel")} />
    </>
  )
}
