"use client"

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import Link from "next/link"
import { Eye, Loader2, Play, ShieldAlert, Undo2 } from "lucide-react"
import { useState } from "react"
import { toast } from "sonner"

import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Textarea } from "@/components/ui/textarea"
import { api } from "@/lib/api"
import { formatDateTime, formatRelative } from "@/lib/format"
import { toastError } from "@/lib/hooks"
import { STATUS_VARIANT, TARGET_LABEL, type ActionPlan, type CapabilityInfo, type ResponseAction } from "@/lib/response"

export function StatusBadge({ status }: { status: ResponseAction["status"] }) {
  return <Badge variant={STATUS_VARIANT[status]}>{status}</Badge>
}

/** The exact requests an action sends: what the approver approves. */
export function PlanView({ plan, sha }: { plan: ActionPlan; sha?: string }) {
  return (
    <div className="flex flex-col gap-2 text-xs" data-testid="plan">
      <p className="font-medium">{plan.summary}</p>
      <ol className="flex flex-col gap-1.5">
        {plan.calls.map((c, i) => (
          <li key={i} className="rounded-sm border bg-muted/40 p-2 font-mono text-[11px] break-all">
            {c.ssh ? <>SSH: {c.ssh.join(" ⏎ ")}</> : (
              <>
                <span className="font-semibold">{c.method}</span> {c.path}
                {c.params && Object.keys(c.params).length > 0 && <span className="text-subtle">?{new URLSearchParams(c.params as Record<string, string>).toString()}</span>}
                {c.json !== undefined && <pre className="mt-1 whitespace-pre-wrap">{JSON.stringify(c.json, null, 2)}</pre>}
                {c.form && <pre className="mt-1 whitespace-pre-wrap">{Object.entries(c.form).map(([k, v]) => `${k}=${v}`).join("\n")}</pre>}
              </>
            )}
          </li>
        ))}
      </ol>
      <p className="text-[11px] text-subtle">
        Credentials are added at execution and never shown. {plan.reversible ? "Can be undone from VEXORA." : "Cannot be undone through the vendor API; use its console."}
        {plan.native_expiry && " The device lifts it automatically after the duration."}
        {sha && <> Approval bound to SHA-256 <span className="font-mono">{sha.slice(0, 16)}…</span></>}
      </p>
    </div>
  )
}

interface Collected { client_id: string; flow_id: string; artifacts: string[]; state: { state?: string; total_collected_rows?: number; status?: string }; rows: Record<string, Record<string, unknown>[]> }

function ForensicResults({ id, collections }: { id: string; collections: { client_id: string; flow_id: string; artifacts: string[] }[] }) {
  const q = useQuery({ queryKey: ["response", "forensics", id], queryFn: () => api<{ collections: Collected[] }>(`/response/actions/${id}/forensics`), enabled: false })
  return (
    <div className="flex flex-col gap-2 rounded-md border p-2" data-testid="forensic-results">
      <div className="flex items-center gap-2">
        <span className="font-medium">Collection results</span>
        <span className="text-subtle">{collections.map((c) => `${c.client_id} / ${c.flow_id}`).join(", ")}</span>
        <Button size="sm" variant="outline" className="ml-auto h-7" disabled={q.isFetching} onClick={() => void q.refetch()}>{q.isFetching ? <Loader2 className="size-3.5 animate-spin" /> : <Eye className="size-3.5" />} {q.data ? "Refresh" : "Fetch results"}</Button>
      </div>
      {q.isError && <p className="text-sev-critical">{(q.error as Error).message}</p>}
      {q.data?.collections.map((c) => (
        <div key={c.flow_id} className="flex flex-col gap-1">
          <p>State: <span className="font-medium">{c.state.state ?? "unknown"}</span>{c.state.total_collected_rows != null && <> · {c.state.total_collected_rows} rows collected</>}{c.state.state !== "FINISHED" && <span className="text-subtle"> · results appear when the collection has finished; files stay on the forensics server</span>}</p>
          {Object.entries(c.rows).map(([art, rows]) => (
            <details key={art}><summary className="cursor-pointer font-mono">{art} <span className="font-sans text-subtle">({rows.length} rows{rows.length >= 200 ? ", first 200" : ""})</span></summary>
              <pre className="mt-1 max-h-64 overflow-auto rounded-sm border bg-muted/40 p-2 text-[11px] whitespace-pre-wrap">{JSON.stringify(rows.slice(0, 50), null, 2)}</pre></details>
          ))}
        </div>
      ))}
    </div>
  )
}

export function ActionDialog({ id, onClose }: { id: string; onClose: () => void }) {
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ["response", "action", id], queryFn: () => api<ResponseAction>(`/response/actions/${id}`), refetchInterval: (x) => x.state.data?.status === "executing" ? 2000 : false })
  const [note, setNote] = useState("")
  const [reverseReason, setReverseReason] = useState("")
  const done = (msg: string) => () => { toast.success(msg); void qc.invalidateQueries({ queryKey: ["response"] }) }
  const review = useMutation({
    mutationFn: (decision: "approve" | "reject") => api<ResponseAction>(`/response/actions/${id}/review`, { method: "POST", body: { decision, note: note || null, plan_sha256: q.data!.plan_sha256 } }),
    onSuccess: (a) => done(a.status === "approved" ? "Approved" : "Rejected")(), onError: (e) => toastError(e),
  })
  const execute = useMutation({ mutationFn: () => api<ResponseAction>(`/response/actions/${id}/execute`, { method: "POST" }), onSuccess: (a) => { if (a.status === "succeeded") done("Action executed")(); else { toast.error(a.error ?? "Action failed"); void qc.invalidateQueries({ queryKey: ["response"] }) } }, onError: (e) => toastError(e) })
  const cancel = useMutation({ mutationFn: () => api(`/response/actions/${id}/cancel`, { method: "POST" }), onSuccess: done("Cancelled"), onError: (e) => toastError(e) })
  const reverse = useMutation({ mutationFn: () => api<ResponseAction>(`/response/actions/${id}/reverse`, { method: "POST", body: { reason: reverseReason } }), onSuccess: done("Undo requested; it needs approval like any action"), onError: (e) => toastError(e) })
  const a = q.data
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-2xl">
        <DialogHeader><DialogTitle>{a ? `${a.capability_label}: ${a.target}` : "Response action"}</DialogTitle></DialogHeader>
        {!a ? <Loader2 className="size-4 animate-spin" /> : (
          <div className="flex flex-col gap-3 text-xs" data-testid="action-dialog">
            <p className="flex flex-wrap items-center gap-1.5"><StatusBadge status={a.status} /> on <span className="font-medium">{a.connector_name}</span>
              {a.disruptive && <Badge variant="high"><ShieldAlert className="size-3" /> disruptive</Badge>}
              {a.alert_id && <Link className="text-primary hover:underline" href={`/alerts/${a.alert_id}`}>alert</Link>}</p>
            <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1">
              <dt className="text-muted-foreground">Reason</dt><dd className="whitespace-pre-wrap">{a.reason}</dd>
              <dt className="text-muted-foreground">Requested</dt><dd>{a.requested_by} · {formatDateTime(a.created_at)}</dd>
              {a.reviewed_by && <><dt className="text-muted-foreground">Reviewed</dt><dd>{a.reviewed_by} · {formatDateTime(a.reviewed_at)}{a.review_note && <> · “{a.review_note}”</>}</dd></>}
              {a.executed_by && <><dt className="text-muted-foreground">Executed</dt><dd>{a.executed_by} · {formatDateTime(a.executed_at)}</dd></>}
              {a.expires_at && <><dt className="text-muted-foreground">Auto-undo</dt><dd>{formatDateTime(a.expires_at)} (approved duration)</dd></>}
              {a.reverses_id && <><dt className="text-muted-foreground">Undoes</dt><dd className="font-mono">{a.reverses_id}</dd></>}
              {a.reversed_by_id && <><dt className="text-muted-foreground">Undone by</dt><dd className="font-mono">{a.reversed_by_id}</dd></>}
            </dl>
            <PlanView plan={a.plan} sha={a.plan_sha256} />
            {a.error && <p className="rounded-sm border border-sev-critical/30 bg-sev-critical/10 p-2 text-sev-critical">{a.error}</p>}
            {a.result?.responses && (
              <details><summary className="cursor-pointer font-medium">Vendor responses</summary>
                <pre className="mt-1 max-h-48 overflow-auto rounded-sm border bg-muted/40 p-2 text-[11px] whitespace-pre-wrap">{JSON.stringify(a.result.responses, null, 2)}</pre></details>
            )}
            {a.capability.startsWith("forensics.") && a.status === "succeeded" && <ForensicResults id={a.id} collections={a.result?.collections ?? []} />}
            {(a.can.approve || a.can.reject) && (
              <div className="flex flex-col gap-2 rounded-md border p-2">
                <Label htmlFor="review-note">{a.can.self_approval ? "Justification (required: you requested this action)" : "Note"}</Label>
                <Textarea id="review-note" rows={2} value={note} onChange={(e) => setNote(e.target.value)} />
                <div className="flex gap-2">
                  {a.can.approve && <Button size="sm" disabled={review.isPending} onClick={() => review.mutate("approve")}>{a.can.self_approval ? "Approve own request" : "Approve"}</Button>}
                  {a.can.reject && <Button size="sm" variant="outline" disabled={review.isPending || !note.trim()} onClick={() => review.mutate("reject")}>Reject</Button>}
                </div>
              </div>
            )}
            <div className="flex flex-wrap gap-2">
              {a.can.execute && <Button size="sm" disabled={execute.isPending} onClick={() => execute.mutate()}>{execute.isPending ? <Loader2 className="size-4 animate-spin" /> : <Play className="size-4" />} Execute now</Button>}
              {a.can.cancel && <Button size="sm" variant="ghost" disabled={cancel.isPending} onClick={() => cancel.mutate()}>Cancel request</Button>}
            </div>
            {a.can.reverse && (
              <div className="flex flex-col gap-2 rounded-md border p-2">
                <Label htmlFor="undo-reason">Undo (requests the reverse action, which needs approval)</Label>
                <div className="flex gap-2"><Input id="undo-reason" placeholder="Reason" value={reverseReason} onChange={(e) => setReverseReason(e.target.value)} />
                  <Button size="sm" variant="outline" disabled={reverseReason.trim().length < 5 || reverse.isPending} onClick={() => reverse.mutate()}><Undo2 className="size-4" /> Request undo</Button></div>
              </div>
            )}
          </div>
        )}
      </DialogContent>
    </Dialog>
  )
}

const FORENSIC_ARTIFACTS: [string, string][] = [
  ["Generic.Client.Info", "Client information"],
  ["Windows.System.Pslist", "Processes (Windows)"],
  ["Windows.Network.Netstat", "Network connections (Windows)"],
  ["Windows.System.Services", "Services (Windows)"],
  ["Windows.Sys.StartupItems", "Startup items (Windows)"],
  ["Windows.System.TaskScheduler", "Scheduled tasks (Windows)"],
  ["Windows.Forensics.Prefetch", "Prefetch (Windows)"],
  ["Windows.Sys.Users", "Users (Windows)"],
  ["Linux.Sys.Pslist", "Processes (Linux)"],
  ["Linux.Network.Netstat", "Network connections (Linux)"],
  ["Linux.Sys.Users", "Users (Linux)"],
  ["Linux.Sys.Crontab", "Cron jobs (Linux)"],
]

/** Request a response action: capability → connector → target, with the exact payload previewed first. */
export function RequestActionDialog({ onClose, alertId, entities }: { onClose: () => void; alertId?: string; entities?: { type: string; value: string }[] }) {
  const qc = useQueryClient()
  const caps = useQuery({ queryKey: ["response", "capabilities"], queryFn: () => api<CapabilityInfo[]>("/response/capabilities") })
  const [capKey, setCapKey] = useState("")
  const [connector, setConnector] = useState("")
  const [target, setTarget] = useState("")
  const [duration, setDuration] = useState("")
  const [internal, setInternal] = useState(false)
  const [yara, setYara] = useState("")
  const [arts, setArts] = useState<string[]>([])
  const [reason, setReason] = useState("")
  const [preview, setPreview] = useState<{ plan: ActionPlan; plan_sha256: string } | null>(null)
  const cap = caps.data?.find((c) => c.key === capKey)
  const usable = cap?.connectors.filter((c) => c.usable) ?? []
  const suggestions = (entities ?? []).filter((e) => cap && e.type === ({ host: "host", ip: "ip", hash: "file_hash", user: "user" } as Record<string, string>)[cap.target_type])
  const body = () => ({
    capability: capKey, connector_id: connector, target, reason, alert_id: alertId ?? null,
    params: {
      ...(duration ? { duration_minutes: Number(duration) } : {}), ...(internal ? { allow_internal: true } : {}),
      ...(capKey === "forensics.yara_scan" ? { yara_rule: yara } : {}),
      ...(capKey === "forensics.collect_artifacts" ? { artifacts: arts } : {}),
    },
  })
  const prev = useMutation({ mutationFn: () => api<{ plan: ActionPlan; plan_sha256: string }>("/response/actions/preview", { method: "POST", body: body() }), onSuccess: setPreview, onError: (e) => { setPreview(null); toastError(e) } })
  const create = useMutation({
    mutationFn: () => api<ResponseAction>("/response/actions", { method: "POST", body: body() }),
    onSuccess: () => { toast.success("Requested; it now waits for approval"); void qc.invalidateQueries({ queryKey: ["response"] }); onClose() },
    onError: (e) => toastError(e),
  })
  const reset = () => setPreview(null)
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-xl">
        <DialogHeader><DialogTitle>Request a response action</DialogTitle></DialogHeader>
        <div className="flex flex-col gap-3 text-xs" data-testid="request-action">
          <label className="flex flex-col gap-1">Action
            <select aria-label="Action" className="h-8 rounded-md border bg-background px-2" value={capKey} onChange={(e) => { setCapKey(e.target.value); setConnector(""); setTarget(""); reset() }}>
              <option value="">Choose…</option>
              {caps.data?.map((c) => <option key={c.key} value={c.key}>{c.label} ({c.connectors.filter((x) => x.usable).length} connector{c.connectors.filter((x) => x.usable).length === 1 ? "" : "s"})</option>)}
            </select>
          </label>
          {cap && <p className="text-muted-foreground">{cap.description}</p>}
          {cap && usable.length === 0 && <p className="rounded-sm border border-sev-medium/40 bg-sev-medium/10 p-2">No enabled, validated connector supports this action. Connect one under <Link className="text-primary hover:underline" href={cap.target_type === "ip" ? "/integrations/network" : cap.target_type === "user" ? "/integrations/identity" : cap.key.startsWith("forensics.") ? "/integrations/forensics" : "/integrations/edr"}>Integrations</Link>.</p>}
          {cap && usable.length > 0 && (
            <>
              <label className="flex flex-col gap-1">Connector
                <select aria-label="Connector" className="h-8 rounded-md border bg-background px-2" value={connector} onChange={(e) => { setConnector(e.target.value); reset() }}>
                  <option value="">Choose…</option>
                  {usable.map((c) => <option key={c.id} value={c.id}>{c.name} ({c.vendor})</option>)}
                </select>
              </label>
              <label className="flex flex-col gap-1">{TARGET_LABEL[cap.target_type]}
                <Input aria-label="Target" value={target} onChange={(e) => { setTarget(e.target.value); reset() }} />
              </label>
              {suggestions.length > 0 && <p className="flex flex-wrap gap-1">From the alert: {suggestions.map((s) => <button key={s.value} type="button" className="rounded-sm border px-1.5 font-mono hover:bg-muted" onClick={() => { setTarget(s.value); reset() }}>{s.value}</button>)}</p>}
              {"duration_minutes" in cap.params && (
                <label className="flex flex-col gap-1">Duration in minutes (optional; undone automatically)
                  <Input type="number" min={5} value={duration} onChange={(e) => { setDuration(e.target.value); reset() }} placeholder="e.g. 1440 = 24 h" />
                </label>
              )}
              {cap.key === "forensics.yara_scan" && (
                <label className="flex flex-col gap-1">YARA rule
                  <Textarea aria-label="YARA rule" rows={6} className="font-mono text-[11px]" value={yara} onChange={(e) => { setYara(e.target.value); reset() }}
                    placeholder={'rule suspicious_tool {\n  strings: $a = "mimikatz" nocase\n  condition: $a\n}'} />
                </label>
              )}
              {cap.key === "forensics.collect_artifacts" && (
                <fieldset className="flex flex-col gap-1"><legend className="mb-1">Artifacts (read-only, max 10)</legend>
                  <div className="grid gap-1 sm:grid-cols-2">
                    {FORENSIC_ARTIFACTS.map(([k, l]) => (
                      <label key={k} className="flex items-center gap-1.5" title={k}><input type="checkbox" checked={arts.includes(k)}
                        onChange={(e) => { setArts(e.target.checked ? [...arts, k] : arts.filter((x) => x !== k)); reset() }} />{l}</label>
                    ))}
                  </div>
                </fieldset>
              )}
              {cap.target_type === "ip" && cap.key === "network.block_ip" && (
                <label className="flex items-center gap-2"><input type="checkbox" checked={internal} onChange={(e) => { setInternal(e.target.checked); reset() }} /> Allow an internal (private) address</label>
              )}
              <label className="flex flex-col gap-1">Reason
                <Textarea aria-label="Reason" rows={2} value={reason} onChange={(e) => setReason(e.target.value)} />
              </label>
              <Button variant="outline" className="self-start" disabled={!connector || !target || prev.isPending} onClick={() => prev.mutate()}>
                {prev.isPending ? <Loader2 className="size-4 animate-spin" /> : <Eye className="size-4" />} Preview exact request
              </Button>
              {preview && <PlanView plan={preview.plan} />}
              <Button disabled={!preview || reason.trim().length < 5 || create.isPending} onClick={() => create.mutate()}>Request approval</Button>
              <p className="text-[11px] text-subtle">Nothing is changed until another person approves and someone with execute permission runs it.</p>
            </>
          )}
        </div>
      </DialogContent>
    </Dialog>
  )
}

export function ActionRows({ items, onOpen }: { items: ResponseAction[]; onOpen: (id: string) => void }) {
  return (
    <ul className="divide-y">
      {items.map((a) => (
        <li key={a.id}>
          <button type="button" className="flex w-full flex-wrap items-center gap-x-3 gap-y-1 px-3 py-2 text-left text-xs hover:bg-muted/50" onClick={() => onOpen(a.id)}>
            <StatusBadge status={a.status} />
            <span className="font-medium">{a.capability_label}</span>
            <span className="font-mono">{a.target}</span>
            <span className="text-muted-foreground">on {a.connector_name}</span>
            <span className="ml-auto text-subtle" title={formatDateTime(a.created_at)}>{a.requested_by} · {formatRelative(a.created_at)}</span>
          </button>
        </li>
      ))}
    </ul>
  )
}
