"use client"

import { useMutation } from "@tanstack/react-query"
import { CheckCircle2, ChevronDown, Loader2, MinusCircle, Play, XCircle } from "lucide-react"
import { useState } from "react"

import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { api } from "@/lib/api"
import { toastError } from "@/lib/hooks"
import type { InstalledSkill, SkillReview, SkillRun } from "@/lib/skills"
import { cn } from "@/lib/utils"

export function ReviewSummary({ review }: { review: SkillReview }) {
  const s = review.summary
  return (
    <div className="space-y-1.5 text-xs" data-testid="skill-review">
      <p className={review.ok ? "flex items-center gap-1 text-sev-low" : "flex items-center gap-1 text-sev-critical"}>
        {review.ok ? <CheckCircle2 className="size-3.5" /> : <XCircle className="size-3.5" />}
        {review.ok ? "Passed the security review" : "Failed the security review"}
      </p>
      {review.errors.map((e) => <p key={e} className="ml-5 text-sev-critical">{e}</p>)}
      {s.permissions && (
        <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5">
          <dt className="text-subtle">Permissions it uses</dt><dd className="font-mono">{s.permissions.join(", ") || "none"}</dd>
          <dt className="text-subtle">Tools</dt><dd className="font-mono">{s.tools?.join(", ")}</dd>
          <dt className="text-subtle">Queries your SIEM</dt><dd>{s.siem_queries ? "yes (read-only, bounded)" : "no"}</dd>
          <dt className="text-subtle">Runs code</dt><dd className={s.runs_code ? "font-medium text-sev-medium" : undefined} data-testid="review-runs-code">{s.runs_code ? "yes, in the isolated sandbox runner" : "no"}</dd>
          <dt className="text-subtle">Data leaving VEXORA</dt><dd>{s.data_leaves_vexora}</dd>
          <dt className="text-subtle">Steps</dt><dd>{s.steps}</dd>
        </dl>
      )}
      {review.warnings.map((w) => <p key={w} className="text-sev-medium">Note: {w}</p>)}
      <p className="text-subtle">{s.runs_code
        ? "Its code steps run only in the separate sandbox runner (no network, read-only, CPU/memory/time limits), never in VEXORA itself. Every other step calls a read-only VEXORA tool, and whoever runs a skill must hold its permissions."
        : "Skills are data, not code: each step calls a read-only VEXORA tool, and whoever runs a skill must hold its permissions."}</p>
    </div>
  )
}

export function RunResult({ run }: { run: SkillRun }) {
  const [open, setOpen] = useState<string | null>(null)
  const summary = run.output?.summary as { summary?: string; key_findings?: string[]; recommended_actions?: string[]; confidence?: string; model?: string } | undefined
  return (
    <div className="space-y-2 text-xs" data-testid="skill-run-result">
      <p className="flex items-center gap-2">
        <Badge variant={run.status === "succeeded" ? "success" : run.status === "partial" ? "warning" : "critical"}>{run.status}</Badge>
        <span className="text-subtle">{run.skill_name} v{run.version}{run.duration_ms != null && ` · ${run.duration_ms} ms`}</span>
      </p>
      {run.error && <p className="text-sev-critical">{run.error}</p>}
      {summary?.summary && (
        <div className="rounded-sm border border-ai/30 bg-ai/5 p-2">
          <p className="mb-1 font-medium">AI summary <span className="font-normal text-subtle">({summary.model}, confidence {summary.confidence})</span></p>
          <p>{summary.summary}</p>
          {!!summary.key_findings?.length && <ul className="mt-1 ml-4 list-disc">{summary.key_findings.map((f) => <li key={f}>{f}</li>)}</ul>}
          {!!summary.recommended_actions?.length && <><p className="mt-1 font-medium">Recommended actions</p><ol className="ml-4 list-decimal">{summary.recommended_actions.map((f) => <li key={f}>{f}</li>)}</ol></>}
        </div>
      )}
      <ol className="space-y-1">
        {(run.steps ?? []).map((s) => (
          <li key={s.id} className="rounded-sm border">
            <button type="button" className="flex w-full items-center gap-2 px-2 py-1 text-left" onClick={() => setOpen(open === s.id ? null : s.id)}>
              {s.status === "ok" ? <CheckCircle2 className="size-3.5 text-sev-low" /> : s.status === "failed" ? <XCircle className="size-3.5 text-sev-critical" /> : <MinusCircle className="size-3.5 text-subtle" />}
              <span className="font-medium">{s.title}</span>
              <span className="font-mono text-[11px] text-subtle">{s.tool}</span>
              <span className="ml-auto text-subtle">{s.status === "skipped" ? `skipped: ${s.reason}` : s.status === "failed" ? s.error : s.duration_ms != null ? `${s.duration_ms} ms` : ""}</span>
              {s.output && <ChevronDown className={cn("size-3.5 transition-transform", open === s.id && "rotate-180")} />}
            </button>
            {open === s.id && s.output && <pre className="max-h-72 overflow-auto border-t bg-muted p-2 font-mono text-[11px]">{JSON.stringify(s.output, null, 2)}</pre>}
          </li>
        ))}
      </ol>
    </div>
  )
}

export function RunForm({ skill, initial, alertId, onDone }: { skill: InstalledSkill; initial?: Record<string, string>; alertId?: string; onDone?: (r: SkillRun) => void }) {
  const [values, setValues] = useState<Record<string, string>>(() =>
    Object.fromEntries(Object.entries(skill.inputs).map(([k, s]) => [k, initial?.[k] ?? (s.default != null ? String(s.default) : "")])))
  const [result, setResult] = useState<SkillRun | null>(null)
  const run = useMutation({
    mutationFn: () => api<SkillRun>(`/skills/${skill.id}/run`, {
      method: "POST",
      body: { inputs: Object.fromEntries(Object.entries(values).filter(([, v]) => v !== "")), ...(alertId ? { alert_id: alertId } : {}) },
    }),
    onSuccess: (r) => { setResult(r); onDone?.(r) },
    onError: (e) => toastError(e),
  })
  return (
    <div className="space-y-3">
      <form className="flex flex-wrap items-end gap-2" onSubmit={(e) => { e.preventDefault(); run.mutate() }}>
        {Object.entries(skill.inputs).map(([k, s]) => (
          <label key={k} className="flex flex-col gap-0.5 text-xs">
            <span className="text-subtle">{s.label}{s.required !== false && " *"}</span>
            <Input aria-label={s.label} className="h-8 w-56 text-xs" type={s.type === "integer" ? "number" : "text"} min={s.min} max={s.max}
              value={values[k] ?? ""} onChange={(e) => setValues({ ...values, [k]: e.target.value })} />
          </label>
        ))}
        <Button type="submit" size="sm" disabled={run.isPending || !skill.can_run || !skill.enabled}>{run.isPending ? <Loader2 className="size-4 animate-spin" /> : <Play className="size-4" />} Run</Button>
      </form>
      {!skill.can_run && <p className="text-xs text-sev-medium">You need {skill.missing_permissions.join(", ")} to run this skill.</p>}
      {skill.optional_permissions.length > 0 && <p className="text-[11px] text-subtle">Optional steps need {skill.optional_permissions.join(", ")}; they are skipped if you do not hold it{skill.optional_permissions.includes("ai.execute") && " (AI steps make one billed call)"}.</p>}
      {result && <RunResult run={result} />}
    </div>
  )
}
