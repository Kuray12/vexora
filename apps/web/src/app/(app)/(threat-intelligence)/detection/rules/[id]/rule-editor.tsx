"use client"

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import Link from "next/link"
import { useRouter } from "next/navigation"
import { ArrowLeft, CheckCircle2, Copy, Loader2, Play, Save, Trash2, XCircle } from "lucide-react"
import { useState } from "react"
import { toast } from "sonner"

import { ConfirmDialog } from "@/components/common/confirm-dialog"
import { PageHeader } from "@/components/layout/page-header"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Panel } from "@/components/ui/panel"
import { Switch } from "@/components/ui/switch"
import { ErrorState, LoadingState } from "@/components/ui/states"
import { Textarea } from "@/components/ui/textarea"
import { api } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import { type Backtest, type Fixture, type FixtureResult, RULE_STATUS_VARIANT, type RuleDetail } from "@/lib/detection"
import { formatDateTime, formatRelative } from "@/lib/format"
import { toastError, useDebounced } from "@/lib/hooks"

const template = (uuid: string) => `title: Short description of the behaviour
id: ${uuid}
status: experimental
description: What this rule detects and why it matters.
author: your name
logsource:
    product: windows
    category: process_creation
detection:
    selection:
        Image|endswith: '\\\\whoami.exe'
    condition: selection
falsepositives:
    - Administrative activity
level: medium
tags:
    - attack.discovery
    - attack.t1033
`

interface Validation { ok: boolean; errors: string[]; warnings: string[]; meta: { techniques?: string[]; logsource?: Record<string, string>; title?: string } }
interface BtConnector { id: string; name: string; vendor: string; validated: boolean }

export function RuleEditor({ id }: { id: string }) {
  const isNew = id === "new"
  const qc = useQueryClient()
  const router = useRouter()
  const { can, me } = useAuth()
  const manage = can("detection.manage")
  const rule = useQuery({ queryKey: ["detection", "rule", id], enabled: !isNew, queryFn: () => api<RuleDetail>(`/detection/rules/${id}`) })
  // null = unedited: show the saved rule, or a template with a fresh id for a new rule
  const [content, setContent] = useState<string | null>(null)
  const [newId] = useState(() => crypto.randomUUID())
  const text = content ?? (isNew ? template(newId) : (rule.data?.content ?? ""))
  const debounced = useDebounced(text, 500)
  const live = useQuery({
    queryKey: ["detection", "validate", debounced], enabled: debounced.length >= 10,
    queryFn: () => api<Validation>("/detection/rules/validate", { method: "POST", body: { content: debounced } }),
  })
  const dirty = isNew || (rule.data !== undefined && text !== rule.data.content)
  const refresh = (d: RuleDetail) => { qc.setQueryData(["detection", "rule", id], d); void qc.invalidateQueries({ queryKey: ["detection", "rules"] }) }
  const save = useMutation({
    mutationFn: () => isNew ? api<RuleDetail>("/detection/rules", { method: "POST", body: { content: text } }) : api<RuleDetail>(`/detection/rules/${id}`, { method: "PUT", body: { content: text } }),
    onSuccess: (d) => {
      if (isNew) { toast.success("Draft saved"); router.replace(`/detection/rules/${d.id}`) } else { refresh(d); setContent(null); toast.success(d.status === "draft" && rule.data?.status !== "draft" ? "Saved: the rule is back in draft and needs a new review" : "Saved") }
    },
    onError: (e) => toastError(e),
  })
  const [dialog, setDialog] = useState<null | "approve" | "selfapprove" | "reject" | "deprecate" | "delete">(null)
  const [note, setNote] = useState("")
  const transition = useMutation({
    mutationFn: ({ action, note }: { action: string; note?: string }) => api<RuleDetail>(`/detection/rules/${id}/transition`, { method: "POST", body: { action, note: note || null } }),
    onSuccess: (d) => { refresh(d); toast.success(`Rule ${d.status}`) },
    onError: (e) => toastError(e),
  })

  const copy = useMutation({
    mutationFn: () => api<{ id: string }>(`/detection/rules/${id}/copy`, { method: "POST" }),
    onSuccess: (r) => { toast.success("Copied as a new draft"); void qc.invalidateQueries({ queryKey: ["detection", "rules"] }); router.push(`/detection/rules/${r.id}`) },
    onError: (e) => toastError(e),
  })
  const remove = useMutation({
    mutationFn: () => api(`/detection/rules/${id}`, { method: "DELETE" }),
    onSuccess: () => { toast.success("Rule deleted"); void qc.invalidateQueries({ queryKey: ["detection", "rules"] }); router.push("/detection?tab=rules") },
    onError: (e) => toastError(e),
  })
  const enable = useMutation({
    mutationFn: (enabled: boolean) => api<RuleDetail>(`/detection/rules/${id}/enabled`, { method: "POST", body: { enabled } }),
    onSuccess: (d) => { refresh(d); toast.success(d.enabled ? "Rule enabled: it runs every 5 minutes" : "Rule disabled") },
    onError: (e) => toastError(e),
  })
  if (!isNew && rule.isPending) return <LoadingState />
  if (!isNew && rule.isError) return <ErrorState error={rule.error} />
  const r = rule.data
  const status = r?.status ?? "draft"
  const selfAuthored = r?.updated_by_id === me.user.id
  const v = live.data

  return (
    <>
      <Link href="/detection" className="mb-2 inline-flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground"><ArrowLeft className="size-3" /> Detection rules</Link>
      <PageHeader title={isNew ? "New Sigma rule" : (r?.title ?? "")}
        description={isNew ? "Saved as a draft. A second person with review rights approves it before it can run or count as covered." : `Version ${r?.version} · created by ${r?.created_by ?? "—"} · updated ${formatRelative(r!.updated_at)} by ${r?.updated_by ?? "—"}`}
        actions={!isNew && <div className="flex flex-wrap items-center gap-2">
          <Badge variant={RULE_STATUS_VARIANT[status]} className="capitalize" data-testid="rule-status">{status}</Badge>
          {r?.self_approved && <Badge variant="warning" title="Approved by its own author (four-eyes bypass, justification recorded)">self-approved</Badge>}
          {r?.origin === "ai" && <Badge variant="ai">AI draft</Badge>}{r?.origin === "sigmahq" && <Badge variant="outline">derived from SigmaHQ</Badge>}{r?.origin === "agentic" && <Badge variant="outline">derived from Agentic Attack Detections</Badge>}
          {manage && <Button size="sm" variant="outline" disabled={copy.isPending} onClick={() => copy.mutate()}><Copy className="size-4" /> Copy</Button>}
          {manage && <Button size="sm" variant="outline" className="text-sev-critical" disabled={r?.enabled} title={r?.enabled ? "Disable the rule before deleting it" : undefined} onClick={() => setDialog("delete")}><Trash2 className="size-4" /> Delete</Button>}
        </div>} />

      {r?.origin === "ai" && r.ai_notes && (
        <div className="mb-4 rounded-md border border-ai/30 bg-ai/5 px-3 py-2 text-xs">
          <p className="font-medium">Drafted by AI ({r.ai_notes.provider} · {r.ai_notes.model}{r.ai_notes.pseudonymized ? " · evidence pseudonymised" : ""}){r.origin_alert_id && <> from <Link className="text-primary hover:underline" href={`/alerts/${r.origin_alert_id}`}>this alert</Link></>}. Review every condition before submitting.</p>
          <p className="mt-1"><span className="text-subtle">Rationale: </span>{r.ai_notes.rationale}</p>
          {r.ai_notes.limitations.length > 0 && <p><span className="text-subtle">Limitations: </span>{r.ai_notes.limitations.join("; ")}</p>}
        </div>
      )}
      {r?.review_note && (
        <div className={`mb-4 rounded-md border px-3 py-2 text-xs ${status === "draft" ? "border-sev-medium/40 bg-sev-medium/10" : "bg-muted/50"}`}>
          <span className="font-medium">{status === "draft" ? "Returned by reviewer" : "Review note"} ({r.reviewed_by}, {formatDateTime(r.reviewed_at)}): </span>{r.review_note}
        </div>
      )}

      <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_400px]">
        <div className="flex min-w-0 flex-col gap-4">
          <Panel title="Rule (Sigma YAML)" actions={manage && (
            <Button size="sm" disabled={!dirty || save.isPending || status === "deprecated"} onClick={() => save.mutate()}>{save.isPending ? <Loader2 className="size-4 animate-spin" /> : <Save className="size-4" />} {isNew ? "Save draft" : "Save"}</Button>
          )}>
            <Textarea aria-label="Sigma rule" suppressHydrationWarning rows={24} spellCheck={false} readOnly={!manage || status === "deprecated"} className="font-mono text-xs leading-relaxed" value={text} onChange={(e) => setContent(e.target.value)} />
            {!isNew && status !== "draft" && dirty && <p className="mt-2 text-xs text-sev-medium">Saving a change returns this {status} rule to draft; it needs a new review.</p>}
            <div className="mt-3 text-xs" data-testid="validation" aria-live="polite">
              {!v ? <p className="text-subtle">{live.isFetching ? "Validating…" : ""}</p> : (
                <>
                  <p className={v.ok ? "flex items-center gap-1 text-sev-low" : "flex items-center gap-1 text-sev-critical"}>{v.ok ? <CheckCircle2 className="size-3.5" /> : <XCircle className="size-3.5" />}{v.ok ? "Valid Sigma rule (pySigma reference parser)" : "Not a valid Sigma rule"}</p>
                  {v.errors.map((e) => <p key={e} className="ml-5 text-sev-critical">{e}</p>)}
                  {v.warnings.map((w) => <p key={w} className="ml-5 text-sev-medium">Warning: {w}</p>)}
                  {v.ok && <p className="mt-1 ml-5 text-muted-foreground">ATT&amp;CK: {v.meta.techniques?.join(", ") || "none"} · log source: {Object.values(v.meta.logsource ?? {}).join(" / ") || "—"}</p>}
                </>
              )}
            </div>
          </Panel>
          {!isNew && r && <FixturesPanel key={r.id} rule={r} content={text} manage={manage} onSaved={refresh} />}
          {!isNew && r && manage && <BacktestPanel rule={r} onDone={() => void qc.invalidateQueries({ queryKey: ["detection", "rule", id] })} />}
        </div>

        {!isNew && r && (
          <div className="flex flex-col gap-4">
            <Panel title="Review">
              <div className="flex flex-col gap-2 text-xs">
                {status === "draft" && manage && (
                  <Button size="sm" disabled={dirty || !r.valid || transition.isPending} onClick={() => transition.mutate({ action: "submit" })}>Submit for review</Button>
                )}
                {status === "draft" && manage && (dirty || !r.valid) && <p className="text-subtle">{dirty ? "Save your changes first." : "Fix the validation errors first."}</p>}
                {status === "draft" && manage && !dirty && r.valid && (!r.test_results.some((t) => t.expect === "match" && t.passed) || r.test_results.some((t) => !t.passed)) && <p className="text-subtle">Submitting needs passing fixtures, including one that must fire.</p>}
                {status === "review" && can("detection.approve") && (
                  selfAuthored ? (
                    can("detection.approve_own") ? (
                      <div className="flex flex-col gap-1">
                        <p className="text-muted-foreground">You made the last change. Another reviewer is preferred (four-eyes); your account may approve its own rules with a recorded justification.</p>
                        <Button size="sm" variant="outline" className="self-start" onClick={() => { setNote(""); setDialog("selfapprove") }}>Approve own rule</Button>
                      </div>
                    ) : <p className="text-muted-foreground">You made the last change, so someone else must review this rule (four-eyes).</p>
                  ) : (
                    <div className="flex gap-2">
                      <Button size="sm" onClick={() => { setNote(""); setDialog("approve") }}>Approve</Button>
                      <Button size="sm" variant="outline" onClick={() => { setNote(""); setDialog("reject") }}>Return to author</Button>
                    </div>
                  )
                )}
                {status === "review" && !can("detection.approve") && <p className="text-muted-foreground">Waiting for a reviewer with approval rights.</p>}
                {status === "approved" && <p className="text-muted-foreground">Approved by {r.reviewed_by} {formatRelative(r.reviewed_at!)}. Included in the export and in coverage.</p>}
                {status === "approved" && manage && (
                  <label className="flex items-center gap-2" data-testid="rule-enabled">
                    <Switch checked={r.enabled} disabled={enable.isPending} onCheckedChange={(v) => enable.mutate(v)} />
                    {r.enabled ? "Running every 5 minutes on your SIEM" : "Run on schedule against your SIEM"}
                  </label>
                )}
                {r.run && <p className="text-muted-foreground">{r.run.hits_total} matches so far{r.run.last_run_at && ` · last run ${formatRelative(r.run.last_run_at)} (${r.run.last_status})`}{r.run.last_error && <span className="block text-sev-medium">{r.run.last_error}</span>}</p>}
                {status !== "deprecated" && manage && <Button size="sm" variant="ghost" className="self-start" onClick={() => setDialog("deprecate")}>Deprecate</Button>}
                {status === "deprecated" && manage && <Button size="sm" variant="outline" className="self-start" onClick={() => transition.mutate({ action: "reopen" })}>Reopen as draft</Button>}
              </div>
            </Panel>
            <Panel title="History" description="Every change and decision, newest first">
              <ol className="space-y-1.5 text-xs" data-testid="rule-history">
                {r.history.map((h, i) => (
                  <li key={i}>
                    <span className="font-medium capitalize">{h.action}</span> <span className="text-subtle">v{h.version} · {h.by ?? "—"} · {formatRelative(h.at)}</span>
                    {h.note && <span className="block text-muted-foreground">“{h.note}”</span>}
                  </li>
                ))}
              </ol>
            </Panel>
          </div>
        )}
      </div>

      <ConfirmDialog open={dialog !== null} onOpenChange={(o) => !o && setDialog(null)}
        title={dialog === "approve" ? "Approve rule" : dialog === "selfapprove" ? "Approve your own rule" : dialog === "reject" ? "Return rule to author" : dialog === "delete" ? "Delete rule" : "Deprecate rule"}
        description={
          dialog === "approve" ? "You confirm that you reviewed the detection logic, false positives and backtest. VEXORA does not deploy it; it becomes part of the approved export."
            : dialog === "selfapprove" ? "No second person reviews this rule. Your justification is recorded in the rule history and the audit trail, and the rule is marked self-approved."
              : dialog === "reject" ? "The rule goes back to draft with your note."
                : dialog === "delete" ? "The rule, its fixtures and version history are removed. The deletion is audited; alerts it already raised are kept."
                  : "The rule is excluded from export and coverage."
        }
        confirmLabel={dialog === "approve" || dialog === "selfapprove" ? "Approve" : dialog === "reject" ? "Return to author" : dialog === "delete" ? "Delete" : "Deprecate"}
        destructive={dialog === "deprecate" || dialog === "delete"}
        onConfirm={async () => {
          if (dialog === "delete") { await remove.mutateAsync(); setDialog(null); return }
          await transition.mutateAsync({ action: dialog === "selfapprove" ? "approve" : dialog!, note })
          setDialog(null)
        }}>
        {dialog !== "deprecate" && dialog !== "delete" && <Textarea aria-label="Review note" rows={3}
          placeholder={dialog === "reject" ? "What needs to change (required)" : dialog === "selfapprove" ? "Why approve without a second reviewer? (required, at least 10 characters)" : "Optional note"}
          value={note} onChange={(e) => setNote(e.target.value)} />}
      </ConfirmDialog>
    </>
  )
}

function BacktestPanel({ rule, onDone }: { rule: RuleDetail; onDone: () => void }) {
  const conns = useQuery({ queryKey: ["detection", "backtest-connectors"], queryFn: () => api<BtConnector[]>("/detection/backtest-connectors") })
  const [cid, setCid] = useState("")
  const [hours, setHours] = useState(168)
  const usable = conns.data?.filter((c) => c.validated) ?? []
  const current = cid || usable[0]?.id || ""
  const run = useMutation({
    mutationFn: () => api<Backtest>(`/detection/rules/${rule.id}/backtest`, { method: "POST", body: { connector_id: current, hours } }),
    onSuccess: () => onDone(),
    onError: (e) => toastError(e),
  })
  const bt = rule.last_backtest
  return (
    <Panel title="Backtest" description="Read-only: runs the rule as a query over past events in your SIEM. Nothing is deployed.">
      {conns.data && usable.length === 0 ? <p className="text-xs text-muted-foreground">Needs a validated SIEM connector (Wazuh, Elastic, Splunk, QRadar or Microsoft Sentinel).</p> : (
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <select aria-label="Backtest connector" className="h-8 rounded-md border bg-background px-2" value={current} onChange={(e) => setCid(e.target.value)}>
            {usable.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
          </select>
          <select aria-label="Backtest window" className="h-8 rounded-md border bg-background px-2" value={hours} onChange={(e) => setHours(Number(e.target.value))}>
            {[24, 72, 168, 336, 720].map((h) => <option key={h} value={h}>last {h < 48 ? `${h} h` : `${h / 24} days`}</option>)}
          </select>
          <Button size="sm" variant="outline" disabled={!rule.valid || !current || run.isPending} onClick={() => run.mutate()}>{run.isPending ? <Loader2 className="size-4 animate-spin" /> : <Play className="size-4" />} Run backtest</Button>
          {!rule.valid && <span className="text-subtle">Fix validation errors first.</span>}
        </div>
      )}
      {bt && (
        <div className="mt-3 space-y-1.5 text-xs" data-testid="backtest-result">
          <p>
            {bt.error ? <span className="text-sev-critical">Failed: {bt.error}</span> : <><span className="font-semibold">{bt.hits}{bt.truncated && "+"} matching event(s)</span> in {bt.connector}, {formatDateTime(bt.window_start)} → {formatDateTime(bt.window_end)}</>}
            <span className="text-subtle"> · v{bt.rule_version} · {bt.by} · {formatRelative(bt.at)}</span>
          </p>
          {bt.rule_version !== rule.version && <p className="text-sev-medium">This backtest was run on an earlier version of the rule.</p>}
          <pre className="max-h-32 overflow-auto rounded-sm border bg-muted p-2 font-mono text-[11px] whitespace-pre-wrap">{bt.query}</pre>
          {bt.notes.map((n) => <p key={n} className="text-muted-foreground">Note: {n}</p>)}
          {bt.sample.length > 0 && (
            <ul className="space-y-0.5">{bt.sample.map((s, i) => <li key={i} className="truncate"><span className="font-mono text-subtle">{s.time}</span> {s.host && <span className="font-mono">{s.host}</span>} {s.title}</li>)}</ul>
          )}
        </div>
      )}
    </Panel>
  )
}

interface DraftFixture { name: string; expect: "match" | "no_match"; json: string }

function FixturesPanel({ rule, content, manage, onSaved }: { rule: RuleDetail; content: string; manage: boolean; onSaved: (d: RuleDetail) => void }) {
  const [items, setItems] = useState<DraftFixture[]>(() =>
    (rule.tests ?? []).map((t) => ({ name: t.name, expect: t.expect, json: JSON.stringify(t.event, null, 2) })))
  const [results, setResults] = useState<FixtureResult[] | null>(rule.test_results?.length ? rule.test_results : null)
  const [error, setError] = useState<string | null>(null)
  function parsed(): Fixture[] | null {
    try {
      return items.map((f, i) => {
        const event = JSON.parse(f.json) as unknown
        if (typeof event !== "object" || event === null || Array.isArray(event)) throw new Error(`Fixture ${i + 1}: the event must be a JSON object`)
        return { name: f.name || `Fixture ${i + 1}`, expect: f.expect, event: event as Record<string, unknown> }
      })
    } catch (e) { setError(e instanceof Error ? e.message : "Invalid JSON"); return null }
  }
  const run = useMutation({
    mutationFn: (tests: Fixture[]) => api<FixtureResult[]>("/detection/rules/evaluate", { method: "POST", body: { content, tests } }),
    onSuccess: setResults,
    onError: (e) => toastError(e),
  })
  const save = useMutation({
    mutationFn: (tests: Fixture[]) => api<RuleDetail>(`/detection/rules/${rule.id}/tests`, { method: "PUT", body: { tests } }),
    onSuccess: (d) => { setResults(d.test_results); onSaved(d); toast.success("Fixtures saved") },
    onError: (e) => toastError(e),
  })
  const go = (fn: (t: Fixture[]) => void) => { setError(null); const t = parsed(); if (t) fn(t) }
  const positives = items.filter((f) => f.expect === "match").length
  return (
    <Panel title="Fixtures" description="Sample events in the rule's own field names. At least one must fire the rule and all must pass before review. Add a near-miss that must not fire.">
      <div className="flex flex-col gap-3 text-xs" data-testid="fixtures">
        {items.length === 0 && <p className="text-muted-foreground">No fixtures yet.</p>}
        {items.map((f, i) => {
          const r = results?.[i]
          return (
            <div key={i} className="rounded-sm border p-2">
              <div className="mb-1 flex flex-wrap items-center gap-2">
                <Input aria-label={`Fixture ${i + 1} name`} className="h-7 w-56 text-xs" placeholder={`Fixture ${i + 1}`} value={f.name} disabled={!manage}
                  onChange={(e) => setItems(items.map((x, j) => j === i ? { ...x, name: e.target.value } : x))} />
                <select aria-label={`Fixture ${i + 1} expectation`} className="h-7 rounded-md border bg-background px-2" value={f.expect} disabled={!manage}
                  onChange={(e) => setItems(items.map((x, j) => j === i ? { ...x, expect: e.target.value as DraftFixture["expect"] } : x))}>
                  <option value="match">must fire</option><option value="no_match">must not fire</option>
                </select>
                {r && <Badge variant={r.passed ? "success" : "critical"}>{r.passed ? "pass" : r.error ? "error" : `fail: ${r.actual === "match" ? "fired" : "did not fire"}`}</Badge>}
                {manage && <Button size="xs" variant="ghost" className="ml-auto" onClick={() => { setItems(items.filter((_, j) => j !== i)); setResults(null) }}>Remove</Button>}
              </div>
              <Textarea aria-label={`Fixture ${i + 1} event`} rows={4} spellCheck={false} className="font-mono text-[11px]" value={f.json} disabled={!manage}
                onChange={(e) => setItems(items.map((x, j) => j === i ? { ...x, json: e.target.value } : x))} />
              {r?.error && <p className="mt-1 text-sev-critical">{r.error}</p>}
            </div>
          )
        })}
        {error && <p className="text-sev-critical">{error}</p>}
        {manage && (
          <div className="flex flex-wrap gap-2">
            <Button size="sm" variant="ghost" onClick={() => setItems([...items, { name: "", expect: items.length === 0 ? "match" : "no_match", json: "{\n  \n}" }])}>Add fixture</Button>
            <Button size="sm" variant="outline" disabled={items.length === 0 || run.isPending} onClick={() => go((t) => run.mutate(t))}>Run against the editor</Button>
            <Button size="sm" disabled={save.isPending} onClick={() => go((t) => save.mutate(t))}>Save fixtures</Button>
            {positives === 0 && items.length > 0 && <span className="self-center text-sev-medium">Add one that must fire.</span>}
          </div>
        )}
      </div>
    </Panel>
  )
}
