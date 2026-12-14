"use client"

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import Link from "next/link"
import { useState } from "react"
import { CalendarClock, History, Loader2, Pencil, Play, Plus, Send, Trash2 } from "lucide-react"
import { toast } from "sonner"

import { FormError } from "@/components/auth/form-bits"
import { MODES } from "@/components/ai-intelligence/copilot/agent-run"
import { ConfirmDialog } from "@/components/common/confirm-dialog"
import { PageHeader } from "@/components/layout/page-header"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { ErrorState, LoadingState } from "@/components/ui/states"
import { Switch } from "@/components/ui/switch"
import { Textarea } from "@/components/ui/textarea"
import { api, errorLines } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import { formatDateTime, formatRelative } from "@/lib/format"
import { cn } from "@/lib/utils"

interface Run { id: string; scheduled_for: string; manual: boolean; status: string; reason: string | null; started_at: string | null; finished_at: string | null; conversation_id: string | null; summary: string | null; agent: string | null; tools: number | null; notified: Record<string, string> }
interface Task {
  id: string; name: string; description: string | null; prompt: string; mode: string | null
  schedule_type: "interval" | "cron"; interval_minutes: number | null; cron: string | null; timezone: string
  enabled: boolean; next_run_at: string | null; last_run_at: string | null
  notify: { telegram: boolean; telegram_chat_id: string | null; webhook: boolean; include_answer: boolean; only_on: "always" | "failures" }
  last_run: Run | null
}
interface List { tasks: Task[]; summary: { total: number; enabled: number; interval: number; cron: number; runs_7d: Record<string, number> } }

const STATUS_VARIANT: Record<string, "success" | "critical" | "warning" | "info" | "planned"> = { completed: "success", failed: "critical", skipped: "warning", running: "info", queued: "planned" }
const TEMPLATES: { name: string; mode: string; schedule: Partial<Task>; prompt: string }[] = [
  { name: "Threat hunting sweep", mode: "hunt", schedule: { schedule_type: "interval", interval_minutes: 180 }, prompt: "Hunt across the last 3 hours of alerts: look for lateral movement, credential access, persistence and command-and-control patterns. Separate confirmed findings from leads and list the assets involved." },
  { name: "Daily SOC summary", mode: "investigate", schedule: { schedule_type: "cron", cron: "30 1 * * *", timezone: "Asia/Jakarta" }, prompt: "Summarise the last 24 hours: alert volume and spikes, open incidents and investigations, response actions waiting for approval, and integration health. End with the three things the team should do first." },
  { name: "Critical alert triage", mode: "triage", schedule: { schedule_type: "interval", interval_minutes: 60 }, prompt: "Triage the high and critical alerts of the last hour: which are likely benign, which need an analyst, and why." },
]

function every(t: Pick<Task, "schedule_type" | "interval_minutes" | "cron" | "timezone">) {
  if (t.schedule_type === "cron") return <><span className="font-mono">{t.cron}</span> <span className="text-subtle">{t.timezone}</span></>
  const m = t.interval_minutes ?? 0
  return m % 1440 === 0 ? `every ${m / 1440} d` : m % 60 === 0 ? `every ${m / 60} h` : `every ${m} min`
}

export function TasksView() {
  const { can } = useAuth()
  const qc = useQueryClient()
  const manage = can("operations.manage")
  const q = useQuery({ queryKey: ["agent-tasks"], queryFn: () => api<List>("/copilot/tasks"), refetchInterval: 15_000 })
  const [edit, setEdit] = useState<Task | Partial<Task> | null>(null)
  const [del, setDel] = useState<Task | null>(null)
  const [hist, setHist] = useState<Task | null>(null)
  const runNow = useMutation({
    mutationFn: (t: Task) => api<{ queued: boolean }>(`/copilot/tasks/${t.id}/run`, { method: "POST" }),
    onSuccess: (r) => { toast.success(r.queued ? "Queued: the worker starts it within seconds" : "Already queued"); void qc.invalidateQueries({ queryKey: ["agent-tasks"] }) },
    onError: (e) => toast.error(errorLines(e).join("; ")),
  })
  const remove = useMutation({
    mutationFn: (t: Task) => api(`/copilot/tasks/${t.id}`, { method: "DELETE" }),
    onSuccess: () => { setDel(null); toast.success("Task deleted"); void qc.invalidateQueries({ queryKey: ["agent-tasks"] }) },
  })
  const s = q.data?.summary
  return (
    <>
      <PageHeader title="Scheduled AI Tasks"
        description="Give the SOC agents a standing order: a prompt that runs on a schedule. Each run uses the permissions of the task owner, is saved as a conversation in AI Copilot and can notify Telegram or a webhook."
        actions={manage && <Button size="sm" onClick={() => setEdit({})}><Plus className="size-3.5" /> New task</Button>} />
      {q.isPending ? <LoadingState /> : q.isError ? <ErrorState error={q.error} onRetry={() => void q.refetch()} /> : (
        <>
          <div className="mb-4 grid gap-3 sm:grid-cols-3 xl:grid-cols-6">
            {([["Tasks", s!.total], ["Enabled", s!.enabled], ["Interval", s!.interval], ["Cron", s!.cron], ["Runs · 7 d", Object.values(s!.runs_7d).reduce((a, b) => a + b, 0)], ["Failed · 7 d", s!.runs_7d.failed ?? 0]] as [string, number][]).map(([l, v]) => (
              <div key={l} className="rounded-lg border bg-card px-3 py-2.5"><p className="text-[11px] text-muted-foreground">{l}</p><p className={cn("text-xl font-semibold", l.startsWith("Failed") && v > 0 && "text-sev-critical")}>{v}</p></div>
            ))}
          </div>
          {q.data.tasks.length === 0 ? (
            <div className="rounded-lg border border-dashed px-4 py-8 text-center">
              <CalendarClock className="mx-auto size-6 text-subtle" />
              <p className="mt-2 text-sm font-medium">No scheduled tasks yet</p>
              <p className="text-xs text-muted-foreground">Start from a template; you can change everything before saving.</p>
              {manage && <div className="mt-3 flex flex-wrap justify-center gap-2">{TEMPLATES.map((t) => <Button key={t.name} variant="outline" size="sm" onClick={() => setEdit({ name: t.name, prompt: t.prompt, mode: t.mode, timezone: "UTC", ...t.schedule })}>{t.name}</Button>)}</div>}
            </div>
          ) : (
            <div className="overflow-hidden rounded-lg border bg-card">
              <table className="w-full text-xs" data-testid="agent-tasks">
                <thead className="border-b text-left text-subtle"><tr><th className="px-4 py-2 font-normal">Task</th><th className="font-normal">Agent</th><th className="font-normal">Schedule</th><th className="font-normal">Next run</th><th className="font-normal">Last run</th><th className="font-normal">Notify</th><th className="px-4 text-right font-normal">Actions</th></tr></thead>
                <tbody>
                  {q.data.tasks.map((t) => {
                    const md = MODES.find((m) => m.key === (t.mode ?? "auto"))
                    return (
                      <tr key={t.id} className={cn("border-t align-top", !t.enabled && "opacity-60")}>
                        <td className="max-w-sm px-4 py-2.5"><span className="font-medium">{t.name}</span><span className="mt-0.5 line-clamp-2 block text-[11px] text-subtle">{t.description || t.prompt}</span></td>
                        <td className="py-2.5">{md?.agent ?? "Auto-route"}{md?.level && <span className="ml-1 font-mono text-[10px] text-subtle">{md.level}</span>}</td>
                        <td className="py-2.5">{every(t)}</td>
                        <td className="py-2.5 text-muted-foreground" title={t.next_run_at ? formatDateTime(t.next_run_at) : undefined}>{t.enabled && t.next_run_at ? formatRelative(t.next_run_at) : "—"}</td>
                        <td className="py-2.5">{t.last_run ? <><Badge variant={STATUS_VARIANT[t.last_run.status] ?? "planned"}>{t.last_run.status}</Badge> <span className="text-subtle">{formatRelative(t.last_run.scheduled_for)}</span></> : <span className="text-subtle">never</span>}</td>
                        <td className="py-2.5 text-muted-foreground">{[t.notify.telegram && "Telegram", t.notify.webhook && "Webhook"].filter(Boolean).join(" · ") || "—"}</td>
                        <td className="px-4 py-2">
                          <span className="flex justify-end gap-0.5">
                            <Button variant="ghost" size="icon" className="size-7" aria-label={`History of ${t.name}`} onClick={() => setHist(t)}><History className="size-3.5" /></Button>
                            {manage && <>
                              <Button variant="ghost" size="icon" className="size-7" aria-label={`Run ${t.name} now`} disabled={runNow.isPending} onClick={() => runNow.mutate(t)}><Play className="size-3.5" /></Button>
                              <Button variant="ghost" size="icon" className="size-7" aria-label={`Edit ${t.name}`} onClick={() => setEdit(t)}><Pencil className="size-3.5" /></Button>
                              <Button variant="ghost" size="icon" className="size-7" aria-label={`Delete ${t.name}`} onClick={() => setDel(t)}><Trash2 className="size-3.5" /></Button>
                            </>}
                          </span>
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          )}
          <p className="mt-3 text-[11px] text-subtle">Each run makes 2 to 7 AI calls (one per reasoning round plus the answer). Recurring operations without a prompt (detection health, intel updates) are on <Link href="/ai/operations" className="text-primary hover:underline">Autonomous Operations</Link>.</p>
        </>
      )}
      {edit && <TaskDialog task={edit} onClose={() => setEdit(null)} />}
      {hist && <HistoryDialog task={hist} onClose={() => setHist(null)} />}
      <ConfirmDialog open={del !== null} onOpenChange={(o) => !o && setDel(null)} title="Delete task" destructive confirmLabel="Delete"
        description={<>The schedule of <b>{del?.name}</b> stops. Past answers stay in AI Copilot.</>}
        onConfirm={async () => { if (del) await remove.mutateAsync(del) }} />
    </>
  )
}

function TaskDialog({ task, onClose }: { task: Task | Partial<Task>; onClose: () => void }) {
  const qc = useQueryClient()
  const existing = "id" in task && task.id ? (task as Task) : null
  const [f, setF] = useState({
    name: task.name ?? "", description: task.description ?? "", prompt: task.prompt ?? "", mode: task.mode ?? "",
    schedule_type: task.schedule_type ?? "interval", interval_minutes: String(task.interval_minutes ?? 180), cron: task.cron ?? "0 * * * *",
    timezone: task.timezone ?? "UTC", enabled: task.enabled ?? true,
  })
  const [n, setN] = useState({ chat: task.notify?.telegram_chat_id ?? "", token: "", webhook: "", include: task.notify?.include_answer ?? false, only: task.notify?.only_on ?? "always", clearTg: false, clearWh: false })
  const [errors, setErrors] = useState<string[] | null>(null)
  const notify = { telegram_chat_id: n.chat || null, telegram_token: n.token || null, webhook_url: n.webhook || null, include_answer: n.include, only_on: n.only, clear_telegram: n.clearTg, clear_webhook: n.clearWh }
  const body = { name: f.name, description: f.description || null, prompt: f.prompt, mode: f.mode || null, schedule_type: f.schedule_type, interval_minutes: f.schedule_type === "interval" ? Number(f.interval_minutes) : null, cron: f.schedule_type === "cron" ? f.cron : null, timezone: f.timezone, enabled: f.enabled, notify }
  const save = useMutation({
    mutationFn: () => api(existing ? `/copilot/tasks/${existing.id}` : "/copilot/tasks", { method: existing ? "PUT" : "POST", body }),
    onSuccess: () => { toast.success(existing ? "Task updated" : "Task scheduled"); void qc.invalidateQueries({ queryKey: ["agent-tasks"] }); onClose() },
    onError: (e) => setErrors(errorLines(e)),
  })
  const test = useMutation({
    mutationFn: () => api<Record<string, string>>("/copilot/tasks/notify-test", { method: "POST", body: { task_id: existing?.id ?? null, telegram_chat_id: n.chat || null, telegram_token: n.token || null, webhook_url: n.webhook || null } }),
    onSuccess: (r) => toast.success(`Test: ${Object.entries(r).map(([k, v]) => `${k} ${v}`).join(", ")}`),
    onError: (e) => setErrors(errorLines(e)),
  })
  const set = (k: keyof typeof f, v: string | boolean) => setF((x) => ({ ...x, [k]: v }))
  return (
    <Dialog open onOpenChange={(o) => !o && !save.isPending && onClose()}>
      <DialogContent className="max-h-[92vh] overflow-y-auto sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>{existing ? "Edit scheduled task" : "New scheduled task"}</DialogTitle>
          <DialogDescription>{existing
            ? "Saving makes you the owner: the task then runs with your permissions and its results land in your AI Copilot conversations."
            : "Runs with your permissions as the task owner. Results land in your AI Copilot conversations."}</DialogDescription>
        </DialogHeader>
        <div className="grid gap-3 sm:grid-cols-2">
          <div className="grid gap-1"><Label htmlFor="tn">Name</Label><Input id="tn" value={f.name} onChange={(e) => set("name", e.target.value)} /></div>
          <div className="grid gap-1"><Label htmlFor="tm">Agent</Label>
            <select id="tm" className="h-9 rounded-md border bg-background px-2 text-sm" value={f.mode} onChange={(e) => set("mode", e.target.value)}>
              {MODES.map((m) => <option key={m.key} value={m.key === "auto" ? "" : m.key}>{m.key === "auto" ? "Auto-route from the prompt" : `${m.agent} (${m.level})`}</option>)}
            </select>
          </div>
          <div className="grid gap-1 sm:col-span-2"><Label htmlFor="td">Description <span className="font-normal text-subtle">(optional)</span></Label><Input id="td" value={f.description} onChange={(e) => set("description", e.target.value)} /></div>
          <div className="grid gap-1 sm:col-span-2"><Label htmlFor="tp">Prompt</Label><Textarea id="tp" rows={5} className="text-xs" value={f.prompt} onChange={(e) => set("prompt", e.target.value)} placeholder="What should the agent do on every run?" /></div>
        </div>
        <fieldset className="grid gap-2 rounded-md border p-3">
          <legend className="px-1 text-xs font-medium">Schedule</legend>
          <div className="flex gap-2" role="radiogroup" aria-label="Schedule type">
            {(["interval", "cron"] as const).map((k) => <button key={k} type="button" role="radio" aria-checked={f.schedule_type === k} onClick={() => set("schedule_type", k)} className={cn("rounded-md border px-3 py-1 text-xs", f.schedule_type === k ? "border-primary bg-primary/10" : "hover:bg-muted")}>{k === "interval" ? "Every N minutes" : "Cron expression"}</button>)}
          </div>
          {f.schedule_type === "interval" ? (
            <div className="flex items-center gap-2 text-xs"><Input aria-label="Interval minutes" type="number" min={15} max={10080} className="h-8 w-24" value={f.interval_minutes} onChange={(e) => set("interval_minutes", e.target.value)} /> minutes <span className="text-subtle">(15 min to 7 days)</span></div>
          ) : (
            <div className="flex flex-wrap items-center gap-2 text-xs"><Input aria-label="Cron" className="h-8 w-40 font-mono" value={f.cron} onChange={(e) => set("cron", e.target.value)} /><Input aria-label="Timezone" className="h-8 w-44" value={f.timezone} onChange={(e) => set("timezone", e.target.value)} /><span className="text-subtle">e.g. 30 1 * * * = 01:30 daily</span></div>
          )}
        </fieldset>
        <fieldset className="grid gap-2 rounded-md border p-3">
          <legend className="px-1 text-xs font-medium">Notifications <span className="font-normal text-subtle">(optional)</span></legend>
          <div className="grid gap-2 sm:grid-cols-2">
            <div className="grid gap-1"><Label htmlFor="tgc" className="text-xs">Telegram chat ID</Label><Input id="tgc" className="h-8 text-xs" value={n.chat} onChange={(e) => setN({ ...n, chat: e.target.value })} placeholder="-100…" /></div>
            <div className="grid gap-1"><Label htmlFor="tgt" className="text-xs">Telegram bot token {existing?.notify.telegram && <span className="font-normal text-subtle">(stored; leave empty to keep)</span>}</Label><Input id="tgt" type="password" autoComplete="off" className="h-8 text-xs" value={n.token} onChange={(e) => setN({ ...n, token: e.target.value })} /></div>
            <div className="grid gap-1 sm:col-span-2"><Label htmlFor="twh" className="text-xs">Webhook URL (https) {existing?.notify.webhook && <span className="font-normal text-subtle">(stored; leave empty to keep)</span>}</Label><Input id="twh" type="password" autoComplete="off" className="h-8 text-xs" value={n.webhook} onChange={(e) => setN({ ...n, webhook: e.target.value })} placeholder="https://…" /></div>
          </div>
          <div className="flex flex-wrap items-center gap-x-4 gap-y-2 text-xs">
            <label className="flex items-center gap-1.5"><Checkbox checked={n.include} onCheckedChange={(v) => setN({ ...n, include: v === true })} /> Include the answer text</label>
            <label className="flex items-center gap-1.5"><Checkbox checked={n.only === "failures"} onCheckedChange={(v) => setN({ ...n, only: v === true ? "failures" : "always" })} /> Only when a run fails</label>
            {existing?.notify.telegram && <label className="flex items-center gap-1.5"><Checkbox checked={n.clearTg} onCheckedChange={(v) => setN({ ...n, clearTg: v === true })} /> Remove Telegram</label>}
            {existing?.notify.webhook && <label className="flex items-center gap-1.5"><Checkbox checked={n.clearWh} onCheckedChange={(v) => setN({ ...n, clearWh: v === true })} /> Remove webhook</label>}
            <Button variant="outline" size="sm" className="ml-auto h-7 text-xs" disabled={test.isPending} onClick={() => test.mutate()}>{test.isPending ? <Loader2 className="size-3.5 animate-spin" /> : <Send className="size-3.5" />} Send test</Button>
          </div>
          <p className="text-[11px] text-subtle">Tokens and webhook URLs are stored encrypted and never shown again. {n.include ? "The answer text will be sent to these external services." : "Only the task name, status and agent are sent; read the answer in AI Copilot."}</p>
        </fieldset>
        <label className="flex items-center gap-2 text-xs"><Switch checked={f.enabled} onCheckedChange={(v) => set("enabled", v)} /> Enabled</label>
        <FormError lines={errors} />
        <DialogFooter>
          <Button variant="outline" onClick={onClose} disabled={save.isPending}>Cancel</Button>
          <Button onClick={() => save.mutate()} disabled={save.isPending || f.name.trim().length < 3 || f.prompt.trim().length < 10}>{save.isPending && <Loader2 className="size-4 animate-spin" />} {existing ? "Save changes" : "Schedule task"}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function HistoryDialog({ task, onClose }: { task: Task; onClose: () => void }) {
  const q = useQuery({ queryKey: ["agent-tasks", "runs", task.id], queryFn: () => api<Run[]>(`/copilot/tasks/${task.id}/runs`), refetchInterval: 10_000 })
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="sm:max-w-2xl">
        <DialogHeader><DialogTitle>Run history · {task.name}</DialogTitle><DialogDescription>Last 30 runs. Answers open in AI Copilot.</DialogDescription></DialogHeader>
        <ul className="max-h-[60vh] divide-y overflow-y-auto text-xs">
          {q.isPending ? <LoadingState /> : (q.data ?? []).length === 0 ? <li className="py-6 text-center text-muted-foreground">No runs yet.</li> : q.data!.map((r) => (
            <li key={r.id} className="py-2">
              <div className="flex flex-wrap items-center gap-2">
                <Badge variant={STATUS_VARIANT[r.status] ?? "planned"}>{r.status}</Badge>
                <span>{formatDateTime(r.scheduled_for)}</span>{r.manual && <span className="text-subtle">manual</span>}
                {r.agent && <span className="text-subtle">{r.agent} · {r.tools} tool calls</span>}
                {Object.keys(r.notified ?? {}).length > 0 && <span className="text-subtle">notify: {Object.entries(r.notified).map(([k, v]) => `${k} ${v}`).join(", ")}</span>}
                {r.conversation_id && <Link href={`/ai/copilot?c=${r.conversation_id}`} className="ml-auto text-primary hover:underline">Open answer</Link>}
              </div>
              {(r.summary || r.reason) && <p className="mt-1 line-clamp-2 text-muted-foreground">{r.summary ?? r.reason}</p>}
            </li>
          ))}
        </ul>
      </DialogContent>
    </Dialog>
  )
}
