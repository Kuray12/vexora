"use client"

import { useQuery } from "@tanstack/react-query"
import Link from "next/link"
import { ArrowUpRight, CheckCircle2, CircleDashed, Plus, Server, ShieldAlert } from "lucide-react"
import { useState } from "react"

import { PageHeader } from "@/components/layout/page-header"
import { PriorityBadge, RunStatusBadge } from "@/components/ai-intelligence/orchestration/status-badges"
import { SubmitRequestDialog } from "@/components/ai-intelligence/orchestration/submit-request-dialog"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Panel } from "@/components/ui/panel"
import { EmptyState, ErrorState, LoadingState } from "@/components/ui/states"
import { StatTile } from "@/components/ui/stat-tile"
import { api } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import { formatDateTime, formatRelative } from "@/lib/format"
import { type OrchestrationEvent, type OrchestratorStatus, type RunSummary } from "@/lib/orchestration"
import type { Page } from "@/lib/types"

/** Lifecycle stages with the capability that actually backs them today. */
function lifecycle(deps: Map<string, boolean>) {
  const has = (k: string) => deps.get(k) === true
  return [
    { stage: "Collect", ok: has("telemetry"), detail: has("telemetry") ? "SIEM ingestion" : "No telemetry source: connect a SIEM" },
    { stage: "Classify", ok: true, detail: "Deterministic classification" },
    { stage: "Triage", ok: true, detail: has("llm") ? "Rule-based + AI" : "Rule-based only (no active AI provider)" },
    { stage: "Investigate", ok: has("telemetry") && has("llm"), detail: "Needs telemetry + model" },
    { stage: "Correlate", ok: true, detail: "Entity correlation, attack graph and timeline" },
    { stage: "Hunt", ok: has("telemetry"), detail: has("telemetry") ? "Scheduled + on demand" : "Needs telemetry" },
    { stage: "Decide", ok: true, detail: "Planning, conditions, escalation" },
    { stage: "Approve", ok: true, detail: "Four-eyes approval of response actions" },
    { stage: "Respond", ok: has("response_integration"), detail: "Needs response integration" },
    { stage: "Verify", ok: false, detail: "Post-action verification (not available yet)" },
    { stage: "Learn", ok: true, detail: "Triage patterns from analyst verdicts" },
  ]
}

export function OrchestratorView() {
  const { can } = useAuth()
  const [submitOpen, setSubmitOpen] = useState(false)
  const status = useQuery({
    queryKey: ["orchestrator", "status"],
    queryFn: () => api<OrchestratorStatus>("/orchestrator/status"),
    refetchInterval: 10_000,
  })
  const active = useQuery({
    queryKey: ["orchestrator", "runs", "active"],
    queryFn: () => api<Page<RunSummary>>("/orchestrator/runs", { query: { active: true, page_size: 10 } }),
    refetchInterval: 5_000,
  })
  const decisions = useQuery({
    queryKey: ["orchestrator", "decisions"],
    queryFn: () => api<OrchestrationEvent[]>("/orchestrator/decisions", { query: { limit: 15 } }),
    refetchInterval: 5_000,
  })

  return (
    <>
      <PageHeader
        title="AI SOC Orchestrator"
        description="Classifies incoming work, selects specialised agents, plans their order and records why. All figures come from persisted orchestration state."
        meta={status.data && (status.data.operational
          ? <Badge variant="success">Operational</Badge>
          : <Badge variant="critical">No worker online</Badge>)}
        actions={can("ai.execute") && (
          <Button onClick={() => setSubmitOpen(true)}><Plus className="size-4" /> Submit analysis request</Button>
        )}
      />

      {status.isPending ? <LoadingState /> : status.isError ? <ErrorState error={status.error} onRetry={() => void status.refetch()} /> : (() => {
        const s = status.data
        const deps = new Map(s.dependencies.map((d) => [d.key, d.available]))
        const last24 = Object.values(s.runs_last_24h).reduce((a, b) => a + b, 0)
        const onlineWorkers = s.workers.filter((w) => w.online)
        return (
          <div className="flex flex-col gap-5">
            <section className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
              <StatTile label="Workers online" value={onlineWorkers.length} tone={onlineWorkers.length ? "success" : "critical"}
                hint={onlineWorkers[0] ? `heartbeat ${formatRelative(onlineWorkers[0].last_seen_at)}` : "start the worker service"} />
              <StatTile label="Steps running" value={s.active_steps.running} />
              <StatTile label="Steps queued" value={s.active_steps.queued} />
              <StatTile label="Runs (24h)" value={last24} hint={Object.entries(s.runs_last_24h).map(([k, v]) => `${v} ${k}`).join(" · ") || "none"} />
              <StatTile label="Escalations (7d)" value={s.escalations_last_7d} tone={s.escalations_last_7d ? "high" : "default"} />
              <StatTile label="Active schedules" value={s.enabled_schedules} />
            </section>

            <Panel title="Autonomous SOC lifecycle" description="Each stage shows the capability that backs it in this installation">
              <ol className="grid grid-cols-2 gap-px overflow-hidden rounded-md border bg-border sm:grid-cols-4 xl:grid-cols-11">
                {lifecycle(deps).map((l, i) => (
                  <li key={l.stage} className="flex flex-col gap-1 bg-card px-3 py-2.5">
                    <span className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wide">
                      <span className="text-subtle">{i + 1}</span> {l.stage}
                    </span>
                    <span className={`flex items-start gap-1 text-[11px] ${l.ok ? "text-sev-low" : "text-subtle"}`}>
                      {l.ok ? <CheckCircle2 className="mt-px size-3 shrink-0" /> : <CircleDashed className="mt-px size-3 shrink-0" />}
                      {l.detail}
                    </span>
                  </li>
                ))}
              </ol>
            </Panel>

            <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_minmax(0,420px)]">
              <Panel title="Active workflows" bodyClassName="p-0"
                actions={<Button variant="ghost" size="sm" asChild><Link href="/ai/executions">All runs <ArrowUpRight className="size-3.5" /></Link></Button>}>
                {active.isPending ? <LoadingState /> : active.isError ? <ErrorState error={active.error} /> :
                  active.data.items.length === 0 ? <EmptyState title="No active workflows">Submitted requests and scheduled operations appear here while they run.</EmptyState> : (
                    <ul className="divide-y">
                      {active.data.items.map((r) => (
                        <li key={r.id}>
                          <Link href={`/ai/executions/${r.id}`} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-4 py-2.5 hover:bg-muted/50">
                            <PriorityBadge priority={r.priority} />
                            <span className="min-w-0 flex-1 truncate text-[13px] font-medium">{r.title}</span>
                            {r.escalated && <ShieldAlert className="size-3.5 text-sev-critical" aria-label="Escalated" />}
                            <RunStatusBadge status={r.status} />
                            <span className="text-xs text-muted-foreground tabular">{r.steps_done}/{r.steps_total} steps</span>
                          </Link>
                        </li>
                      ))}
                    </ul>
                  )}
              </Panel>

              <Panel title="Recent decisions" description="Why the orchestrator did what it did" bodyClassName="p-0">
                {decisions.isPending ? <LoadingState /> : decisions.isError ? <ErrorState error={decisions.error} /> :
                  decisions.data.length === 0 ? <EmptyState title="No decisions recorded yet" /> : (
                    <ul className="divide-y">
                      {decisions.data.map((e) => (
                        <li key={e.id}>
                          <Link href={`/ai/executions/${e.run_id}`} className="flex flex-col gap-0.5 px-4 py-2 hover:bg-muted/50">
                            <span className="flex items-center gap-2 text-[11px]">
                              <Badge variant="outline" className="font-mono">{e.kind}</Badge>
                              {e.step_seq !== null && <span className="text-subtle">step #{e.step_seq}</span>}
                              <time className="ml-auto text-subtle" title={formatDateTime(e.occurred_at)}>{formatRelative(e.occurred_at)}</time>
                            </span>
                            <span className="text-xs text-muted-foreground">{e.message}</span>
                          </Link>
                        </li>
                      ))}
                    </ul>
                  )}
              </Panel>
            </div>

            <div className="grid gap-5 xl:grid-cols-2">
              <Panel title="External dependencies" description="Probed configuration; agents needing an unavailable dependency report BLOCKED" bodyClassName="p-0">
                <ul className="divide-y">
                  {s.dependencies.map((d) => (
                    <li key={d.key} className="flex items-center gap-3 px-4 py-2 text-[13px]">
                      {d.available ? <CheckCircle2 className="size-3.5 text-sev-low" /> : <CircleDashed className="size-3.5 text-subtle" />}
                      <span className="flex-1">{d.label}</span>
                      {d.available ? <Badge variant="success">available</Badge> : <Badge variant="planned">{d.how_to_enable}</Badge>}
                    </li>
                  ))}
                </ul>
              </Panel>
              <Panel title="Workers" bodyClassName="p-0">
                {s.workers.length === 0 ? <EmptyState title="No worker has reported">Run the <code className="font-mono">worker</code> service.</EmptyState> : (
                  <ul className="divide-y">
                    {s.workers.map((w) => (
                      <li key={w.worker_id} className="flex flex-wrap items-center gap-3 px-4 py-2 text-[13px]">
                        <Server className="size-3.5 text-muted-foreground" />
                        <span className="min-w-0 flex-1 truncate font-mono text-xs">{w.worker_id}</span>
                        <span className="text-xs text-muted-foreground">{w.active_steps}/{w.concurrency} busy</span>
                        {w.online ? <Badge variant="success">online</Badge> : <Badge variant="info">offline · {formatRelative(w.last_seen_at)}</Badge>}
                      </li>
                    ))}
                  </ul>
                )}
              </Panel>
            </div>
            <p className="text-[11px] text-subtle">Generated {formatDateTime(s.generated_at)}</p>
          </div>
        )
      })()}

      {can("ai.execute") && <SubmitRequestDialog open={submitOpen} onOpenChange={setSubmitOpen} />}
    </>
  )
}
