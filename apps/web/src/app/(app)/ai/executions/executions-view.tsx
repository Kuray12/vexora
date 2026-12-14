"use client"

import { keepPreviousData, useQuery } from "@tanstack/react-query"
import Link from "next/link"
import { useRouter } from "next/navigation"
import { ShieldAlert } from "lucide-react"
import { useState } from "react"

import { Pagination } from "@/components/common/pagination"
import { PageHeader } from "@/components/layout/page-header"
import { PriorityBadge, RunStatusBadge } from "@/components/ai-intelligence/orchestration/status-badges"
import { Badge } from "@/components/ui/badge"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { EmptyState, ErrorState, LoadingState } from "@/components/ui/states"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { api } from "@/lib/api"
import { formatDateTime, formatRelative } from "@/lib/format"
import { humanize, type RunSummary } from "@/lib/orchestration"
import type { Page } from "@/lib/types"

const PAGE_SIZE = 25

function Filter({ label, value, onChange, options }: {
  label: string; value: string; onChange: (v: string) => void; options: [string, string][]
}) {
  return (
    <Select value={value} onValueChange={onChange}>
      <SelectTrigger aria-label={label} className="sm:w-44"><SelectValue /></SelectTrigger>
      <SelectContent>{options.map(([v, l]) => <SelectItem key={v} value={v}>{l}</SelectItem>)}</SelectContent>
    </Select>
  )
}

export function ExecutionsView() {
  const router = useRouter()
  const [status, setStatus] = useState("all")
  const [priority, setPriority] = useState("all")
  const [trigger, setTrigger] = useState("all")
  const [page, setPage] = useState(1)
  const q = useQuery({
    queryKey: ["orchestrator", "runs", { status, priority, trigger, page }],
    queryFn: () => api<Page<RunSummary>>("/orchestrator/runs", {
      query: {
        status: status === "all" || status === "active" ? undefined : status,
        active: status === "active" ? true : undefined,
        priority: priority === "all" ? undefined : priority,
        trigger_type: trigger === "all" ? undefined : trigger,
        page, page_size: PAGE_SIZE,
      },
    }),
    placeholderData: keepPreviousData,
    refetchInterval: 10_000,
  })
  const set = (fn: (v: string) => void) => (v: string) => { fn(v); setPage(1) }

  return (
    <>
      <PageHeader title="Execution History" description="Every orchestration run with its trigger, classification, agents and outcome." />
      <div className="rounded-lg border bg-card">
        <div className="flex flex-col gap-2 border-b p-3 sm:flex-row">
          <Filter label="Status" value={status} onChange={set(setStatus)} options={[
            ["all", "All statuses"], ["active", "Active"], ["completed", "Completed"], ["blocked", "Blocked"],
            ["failed", "Failed"], ["paused", "Paused"], ["cancelled", "Cancelled"], ["rejected", "Rejected"]]} />
          <Filter label="Priority" value={priority} onChange={set(setPriority)} options={[
            ["all", "All priorities"], ["P1", "P1"], ["P2", "P2"], ["P3", "P3"], ["P4", "P4"]]} />
          <Filter label="Trigger" value={trigger} onChange={set(setTrigger)} options={[
            ["all", "All triggers"], ["manual", "Analyst request"], ["schedule", "Scheduled"], ["event", "Event (ingestion)"]]} />
        </div>
        {q.isPending ? <LoadingState /> : q.isError ? <ErrorState error={q.error} onRetry={() => void q.refetch()} /> :
          q.data.items.length === 0 ? <EmptyState title="No runs match these filters" /> : (
            <>
              <div className="hidden md:block">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Run</TableHead>
                      <TableHead>Class</TableHead>
                      <TableHead>Priority</TableHead>
                      <TableHead>Agents</TableHead>
                      <TableHead>Status</TableHead>
                      <TableHead className="text-right">Started</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {q.data.items.map((r) => (
                      <TableRow key={r.id} className="cursor-pointer" onClick={() => router.push(`/ai/executions/${r.id}`)}>
                        <TableCell className="max-w-72">
                          <Link href={`/ai/executions/${r.id}`} onClick={(e) => e.stopPropagation()} className="flex items-center gap-1.5 font-medium hover:underline">
                            {r.escalated && <ShieldAlert className="size-3.5 shrink-0 text-sev-critical" aria-label="Escalated" />}
                            <span className="truncate">{r.title}</span>
                          </Link>
                          <span className="text-[11px] text-muted-foreground">{r.trigger_type === "manual" ? "Analyst request" : humanize(r.trigger_type)} · {r.source}</span>
                        </TableCell>
                        <TableCell className="font-mono text-xs">{r.event_class}</TableCell>
                        <TableCell><PriorityBadge priority={r.priority} /></TableCell>
                        <TableCell className="max-w-64 text-xs text-muted-foreground"><span className="line-clamp-2">{r.agents.join(" → ")}</span></TableCell>
                        <TableCell><RunStatusBadge status={r.status} /></TableCell>
                        <TableCell className="text-right text-xs text-muted-foreground" title={formatDateTime(r.created_at)}>{formatRelative(r.created_at)}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
              <ul className="divide-y md:hidden">
                {q.data.items.map((r) => (
                  <li key={r.id}>
                    <Link href={`/ai/executions/${r.id}`} className="flex flex-col gap-1.5 px-4 py-3">
                      <span className="flex items-center gap-2"><PriorityBadge priority={r.priority} /><span className="truncate font-medium">{r.title}</span></span>
                      <span className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                        <RunStatusBadge status={r.status} /> <Badge variant="outline" className="font-mono">{r.event_class}</Badge> {formatRelative(r.created_at)}
                      </span>
                    </Link>
                  </li>
                ))}
              </ul>
              <Pagination page={page} pageSize={PAGE_SIZE} total={q.data.total} onPage={setPage} />
            </>
          )}
      </div>
    </>
  )
}
