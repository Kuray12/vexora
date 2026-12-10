"use client"

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import Link from "next/link"
import { CalendarClock, History, Loader2, Play, Plus, Trash2 } from "lucide-react"
import { useState, type FormEvent } from "react"
import { toast } from "sonner"

import { Field, FormError } from "@/components/auth/form-bits"
import { ConfirmDialog } from "@/components/common/confirm-dialog"
import { PageHeader } from "@/components/layout/page-header"
import { RunStatusBadge } from "@/components/ai-intelligence/orchestration/status-badges"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import {
  Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle,
} from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet"
import { EmptyState, ErrorState, LoadingState } from "@/components/ui/states"
import { Switch } from "@/components/ui/switch"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { api, errorLines } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import { formatDateTime, formatRelative } from "@/lib/format"
import { toastError } from "@/lib/hooks"
import { humanize, OPERATIONS, type RunStatus, type Schedule, type ScheduleExecution } from "@/lib/orchestration"
import type { Page } from "@/lib/types"

const opLabel = (v: string) => OPERATIONS.find((o) => o.value === v)?.label ?? v
const TZ_SUGGESTIONS = ["UTC", "Asia/Jakarta", "Asia/Makassar", "Asia/Jayapura", "Asia/Singapore", "Europe/London", "America/New_York"]

export function OperationsView() {
  const { can } = useAuth()
  const manage = can("operations.manage")
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ["schedules"], queryFn: () => api<Schedule[]>("/operations/schedules"), refetchInterval: 15_000 })
  const [createOpen, setCreateOpen] = useState(false)
  const [history, setHistory] = useState<Schedule | null>(null)
  const [del, setDel] = useState<Schedule | null>(null)

  const patch = useMutation({
    mutationFn: ({ id, body }: { id: string; body: object }) => api<Schedule>(`/operations/schedules/${id}`, { method: "PATCH", body }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["schedules"] }),
    onError: (e) => toastError(e),
  })
  const runNow = useMutation({
    mutationFn: (id: string) => api<ScheduleExecution>(`/operations/schedules/${id}/run`, { method: "POST" }),
    onSuccess: (ex) => {
      void qc.invalidateQueries({ queryKey: ["schedules"] })
      if (ex.status === "skipped_overlap") toast.warning(ex.reason ?? "Skipped: previous run still active")
      else toast.success("Operation triggered")
    },
    onError: (e) => toastError(e),
  })

  return (
    <>
      <PageHeader
        title="Scheduled operations"
        description="Administrator-defined recurring operations. Each slot runs exactly once (database-enforced), overlapping runs are skipped, and every execution is recorded."
        actions={manage && <Button onClick={() => setCreateOpen(true)}><Plus className="size-4" /> New schedule</Button>}
      />
      <div className="rounded-lg border bg-card">
        {q.isPending ? <LoadingState /> : q.isError ? <ErrorState error={q.error} onRetry={() => void q.refetch()} /> :
          q.data.length === 0 ? (
            <EmptyState title="No scheduled operations">
              Nothing runs on a schedule until an administrator creates one. No operational schedules are hard-coded.
            </EmptyState>
          ) : (
            <div className="overflow-x-auto">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Schedule</TableHead>
                    <TableHead>Agent</TableHead>
                    <TableHead>Cron (timezone)</TableHead>
                    <TableHead>Next run</TableHead>
                    <TableHead>Last result</TableHead>
                    <TableHead>Enabled</TableHead>
                    <TableHead className="text-right">Actions</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {q.data.map((s) => (
                    <TableRow key={s.id}>
                      <TableCell><p className="font-medium">{s.name}</p><p className="text-[11px] text-muted-foreground">{opLabel(s.operation)}</p></TableCell>
                      <TableCell className="text-xs">{humanize(s.agent_key)}</TableCell>
                      <TableCell className="font-mono text-xs">{s.cron} <span className="text-subtle">({s.timezone})</span></TableCell>
                      <TableCell className="text-xs" title={formatDateTime(s.next_run_at)}>{s.next_run_at ? formatDateTime(s.next_run_at) : <span className="text-subtle">—</span>}</TableCell>
                      <TableCell>{s.last_status
                        ? (s.last_status === "skipped_overlap" ? <Badge variant="warning">Skipped (overlap)</Badge> : s.last_status === "triggered" ? <Badge variant="outline">Triggered</Badge> : <RunStatusBadge status={s.last_status as RunStatus} />)
                        : <span className="text-xs text-subtle">never run</span>}</TableCell>
                      <TableCell><Switch checked={s.enabled} disabled={!manage || patch.isPending} aria-label={`Enable ${s.name}`}
                        onCheckedChange={(v) => patch.mutate({ id: s.id, body: { enabled: v } })} /></TableCell>
                      <TableCell className="text-right">
                        <div className="inline-flex gap-1">
                          <Button variant="ghost" size="icon-sm" aria-label="Execution history" onClick={() => setHistory(s)}><History className="size-3.5" /></Button>
                          {manage && <Button variant="ghost" size="icon-sm" aria-label="Run now" disabled={runNow.isPending} onClick={() => runNow.mutate(s.id)}><Play className="size-3.5" /></Button>}
                          {manage && <Button variant="ghost" size="icon-sm" aria-label="Delete schedule" onClick={() => setDel(s)}><Trash2 className="size-3.5" /></Button>}
                        </div>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          )}
      </div>
      <p className="mt-3 text-[11px] text-subtle">Missed slots (for example while workers were offline) are not back-filled; the scheduler runs once and continues with the next future slot. Minimum interval: 5 minutes.</p>

      {manage && <CreateScheduleDialog open={createOpen} onOpenChange={setCreateOpen} />}
      <Sheet open={history !== null} onOpenChange={(o) => !o && setHistory(null)}>
        <SheetContent className="w-full gap-0 sm:max-w-lg">{history && <ExecutionsPanel schedule={history} />}</SheetContent>
      </Sheet>
      <ConfirmDialog open={del !== null} onOpenChange={(o) => !o && setDel(null)} title="Delete schedule"
        description={`“${del?.name}” and its execution records are removed. Runs it already triggered are kept.`}
        confirmLabel="Delete" destructive
        onConfirm={async () => {
          try {
            await api(`/operations/schedules/${del!.id}`, { method: "DELETE" })
            void qc.invalidateQueries({ queryKey: ["schedules"] })
            toast.success("Schedule deleted")
          } catch (e) { toastError(e); throw e }
        }} />
    </>
  )
}

function CreateScheduleDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  const qc = useQueryClient()
  const [name, setName] = useState("")
  const [operation, setOperation] = useState("threat_hunt")
  const [cron, setCron] = useState("0 2 * * *")
  const [tz, setTz] = useState(() => Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC")
  const [errors, setErrors] = useState<string[] | null>(null)
  const create = useMutation({
    mutationFn: () => api<Schedule>("/operations/schedules", { method: "POST", body: { name, operation, cron, timezone: tz } }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["schedules"] })
      toast.success("Schedule created")
      setName(""); setErrors(null); onOpenChange(false)
    },
    onError: (e) => setErrors(errorLines(e)),
  })
  function submit(e: FormEvent) { e.preventDefault(); setErrors(null); create.mutate() }

  return (
    <Dialog open={open} onOpenChange={(o) => !create.isPending && onOpenChange(o)}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2"><CalendarClock className="size-4" /> New scheduled operation</DialogTitle>
          <DialogDescription>The orchestrator routes each run to the responsible agent. Agents with missing dependencies record a BLOCKED result.</DialogDescription>
        </DialogHeader>
        <form id="create-schedule" onSubmit={submit} className="flex flex-col gap-4">
          <Field id="sc-name" label="Name"><Input id="sc-name" required minLength={3} maxLength={120} value={name} onChange={(e) => setName(e.target.value)} /></Field>
          <Field id="sc-op" label="Operation">
            <Select value={operation} onValueChange={setOperation}>
              <SelectTrigger id="sc-op" className="w-full"><SelectValue /></SelectTrigger>
              <SelectContent>{OPERATIONS.map((o) => <SelectItem key={o.value} value={o.value}>{o.label}</SelectItem>)}</SelectContent>
            </Select>
          </Field>
          <div className="grid grid-cols-2 gap-3">
            <Field id="sc-cron" label="Cron expression" hint="min hour day month weekday"><Input id="sc-cron" required className="font-mono" value={cron} onChange={(e) => setCron(e.target.value)} /></Field>
            <Field id="sc-tz" label="Timezone (IANA)">
              <Input id="sc-tz" required list="tz-suggestions" value={tz} onChange={(e) => setTz(e.target.value)} />
              <datalist id="tz-suggestions">{TZ_SUGGESTIONS.map((z) => <option key={z} value={z} />)}</datalist>
            </Field>
          </div>
          <FormError lines={errors} />
        </form>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)} disabled={create.isPending}>Cancel</Button>
          <Button type="submit" form="create-schedule" disabled={create.isPending}>{create.isPending && <Loader2 className="size-4 animate-spin" />} Create</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function ExecutionsPanel({ schedule }: { schedule: Schedule }) {
  const q = useQuery({
    queryKey: ["schedules", schedule.id, "executions"],
    queryFn: () => api<Page<ScheduleExecution>>(`/operations/schedules/${schedule.id}/executions`, { query: { page_size: 50 } }),
  })
  return (
    <>
      <SheetHeader className="border-b">
        <SheetTitle>{schedule.name}</SheetTitle>
        <SheetDescription className="font-mono text-xs">{schedule.cron} · {schedule.timezone}</SheetDescription>
      </SheetHeader>
      <div className="overflow-y-auto">
        {q.isPending ? <LoadingState /> : q.isError ? <ErrorState error={q.error} /> : q.data.items.length === 0 ? <EmptyState title="Not executed yet" /> : (
          <ul className="divide-y">
            {q.data.items.map((e) => (
              <li key={e.id} className="flex flex-col gap-1 px-4 py-2.5 text-xs">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-medium">{formatDateTime(e.scheduled_for)}</span>
                  {e.manual && <Badge variant="outline">manual</Badge>}
                  {e.status === "skipped_overlap" ? <Badge variant="warning">skipped (overlap)</Badge> : e.run_status ? <RunStatusBadge status={e.run_status} /> : <Badge variant="outline">triggered</Badge>}
                  <span className="ml-auto text-subtle">{formatRelative(e.triggered_at)}</span>
                </div>
                {e.reason && <p className="text-muted-foreground">{e.reason}</p>}
                {e.run_id && <Link href={`/ai/executions/${e.run_id}`} className="text-primary hover:underline">View run</Link>}
              </li>
            ))}
          </ul>
        )}
      </div>
    </>
  )
}
