"use client"

import { useMutation, useQueryClient } from "@tanstack/react-query"
import { useRouter } from "next/navigation"
import { AlertTriangle, ArrowRight, Loader2, ShieldAlert } from "lucide-react"
import { useState } from "react"
import { toast } from "sonner"

import { Field, FormError } from "@/components/auth/form-bits"
import { PriorityBadge } from "@/components/ai-intelligence/orchestration/status-badges"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import {
  Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle,
} from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Textarea } from "@/components/ui/textarea"
import { api, errorLines } from "@/lib/api"
import { humanize, SIGNALS, type PreviewResult, type RunDetail } from "@/lib/orchestration"

const KINDS = ["security_alert", "threat_intel", "vulnerability", "detection_quality"] as const
const CATEGORIES = ["authentication", "process_execution", "network", "malware", "lateral_movement",
  "data_access", "vulnerability", "detection_rule", "application", "other"] as const
const SEVERITIES = ["critical", "high", "medium", "low", "informational", "unknown"] as const
const CRITICALITY = ["critical", "high", "medium", "low", "unknown"] as const
const ENTITY_TYPES = ["user", "host", "ip", "domain", "url", "process", "file_hash", "cve"]

function parseEntities(text: string): { entities: { type: string; value: string }[]; errors: string[] } {
  const entities: { type: string; value: string }[] = []
  const errors: string[] = []
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim()
    if (!line) continue
    const i = line.indexOf(":")
    const type = line.slice(0, i).trim()
    const value = line.slice(i + 1).trim()
    if (i < 1 || !ENTITY_TYPES.includes(type) || !value) errors.push(`Invalid entity line: “${line}”`)
    else entities.push({ type, value })
  }
  return { entities, errors }
}

function Sel<T extends string>({ id, value, onChange, options }: {
  id: string; value: T; onChange: (v: T) => void; options: readonly T[]
}) {
  return (
    <Select value={value} onValueChange={(v) => onChange(v as T)}>
      <SelectTrigger id={id} className="w-full"><SelectValue /></SelectTrigger>
      <SelectContent>{options.map((o) => <SelectItem key={o} value={o}>{humanize(o)}</SelectItem>)}</SelectContent>
    </Select>
  )
}

export function SubmitRequestDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  const qc = useQueryClient()
  const router = useRouter()
  const [kind, setKind] = useState<(typeof KINDS)[number]>("security_alert")
  const [category, setCategory] = useState<(typeof CATEGORIES)[number]>("authentication")
  const [severity, setSeverity] = useState<(typeof SEVERITIES)[number]>("medium")
  const [criticality, setCriticality] = useState<(typeof CRITICALITY)[number]>("unknown")
  const [signals, setSignals] = useState<string[]>([])
  const [title, setTitle] = useState("")
  const [entitiesText, setEntitiesText] = useState("")
  const [mitre, setMitre] = useState("")
  const [preview, setPreview] = useState<PreviewResult | null>(null)
  const [errors, setErrors] = useState<string[] | null>(null)

  function body() {
    const { entities, errors: entErr } = parseEntities(entitiesText)
    if (entErr.length) throw new Error(entErr.join("\n"))
    return {
      kind, category, source_severity: severity, asset_criticality: criticality, signals,
      title: title.trim(), source: "manual", entities,
      mitre_techniques: mitre.split(/[,\s]+/).map((s) => s.trim().toUpperCase()).filter(Boolean),
    }
  }

  const previewM = useMutation({
    mutationFn: () => api<PreviewResult>("/orchestrator/preview", { method: "POST", body: body() }),
    onSuccess: (p) => { setPreview(p); setErrors(null) },
    onError: (e) => setErrors(e instanceof Error && !("status" in e) ? e.message.split("\n") : errorLines(e)),
  })
  const submitM = useMutation({
    mutationFn: () => api<RunDetail>("/orchestrator/runs", { method: "POST", body: body() }),
    onSuccess: (r) => {
      void qc.invalidateQueries({ queryKey: ["orchestrator"] })
      toast.success("Request submitted to the orchestrator")
      onOpenChange(false)
      router.push(`/ai/executions/${r.id}`)
    },
    onError: (e) => setErrors(e instanceof Error && !("status" in e) ? e.message.split("\n") : errorLines(e)),
  })

  const dirty = () => setPreview(null)

  return (
    <Dialog open={open} onOpenChange={(o) => !submitM.isPending && onOpenChange(o)}>
      <DialogContent className="max-h-[92svh] overflow-y-auto sm:max-w-3xl">
        <DialogHeader>
          <DialogTitle>Submit analysis request</DialogTitle>
          <DialogDescription>
            Analyst-submitted facts are recorded as <strong>not verified</strong>. Routing uses only the structured
            fields below; the title is display-only and never influences decisions.
          </DialogDescription>
        </DialogHeader>
        <div className="grid gap-4 sm:grid-cols-4">
          <Field id="rq-kind" label="Request type"><Sel id="rq-kind" value={kind} options={KINDS} onChange={(v) => { setKind(v); dirty() }} /></Field>
          <Field id="rq-cat" label="Category"><Sel id="rq-cat" value={category} options={CATEGORIES} onChange={(v) => { setCategory(v); dirty() }} /></Field>
          <Field id="rq-sev" label="Source severity"><Sel id="rq-sev" value={severity} options={SEVERITIES} onChange={(v) => { setSeverity(v); dirty() }} /></Field>
          <Field id="rq-crit" label="Asset criticality"><Sel id="rq-crit" value={criticality} options={CRITICALITY} onChange={(v) => { setCriticality(v); dirty() }} /></Field>
          <Field id="rq-title" label="Title (display only)" className="sm:col-span-4">
            <Input id="rq-title" maxLength={300} value={title} onChange={(e) => setTitle(e.target.value)} />
          </Field>
          <fieldset className="sm:col-span-4">
            <legend className="mb-1.5 text-xs font-medium text-muted-foreground">Observed signals</legend>
            <div className="grid grid-cols-2 gap-x-4 gap-y-1.5 rounded-md border p-3 md:grid-cols-3">
              {SIGNALS.map((s) => (
                <label key={s} className="flex items-center gap-2 text-xs">
                  <Checkbox checked={signals.includes(s)} aria-label={s}
                    onCheckedChange={(v) => { setSignals(v === true ? [...signals, s] : signals.filter((x) => x !== s)); dirty() }} />
                  <span className="font-mono text-[11px]">{s}</span>
                </label>
              ))}
            </div>
          </fieldset>
          <Field id="rq-ent" label="Entities (one per line, type:value)" className="sm:col-span-2"
            hint={`Types: ${ENTITY_TYPES.join(", ")}`}>
            <Textarea id="rq-ent" rows={3} className="font-mono text-xs" placeholder={"user:jdoe\nip:192.0.2.10"}
              value={entitiesText} onChange={(e) => { setEntitiesText(e.target.value); dirty() }} />
          </Field>
          <Field id="rq-mitre" label="MITRE ATT&CK techniques" className="sm:col-span-2" hint="e.g. T1110, T1059.001">
            <Input id="rq-mitre" className="font-mono text-xs" value={mitre} onChange={(e) => { setMitre(e.target.value); dirty() }} />
          </Field>
        </div>

        <FormError lines={errors} />

        {preview && (
          <div className="rounded-md border" data-testid="plan-preview">
            <div className="flex flex-wrap items-center gap-2 border-b px-3 py-2 text-xs">
              <span className="font-medium">Plan preview</span>
              <Badge variant="outline" className="font-mono">{preview.classification.event_class}</Badge>
              <PriorityBadge priority={preview.classification.priority} />
              <span className="text-subtle">score {preview.classification.score} · {preview.classification.score_kind}</span>
              {preview.classification.escalate && <Badge variant="critical"><ShieldAlert /> Human escalation</Badge>}
            </div>
            <ul className="space-y-0.5 px-3 py-2 text-[11px] text-muted-foreground">
              {preview.classification.reasons.map((r) => <li key={r} className="font-mono">{r}</li>)}
            </ul>
            {preview.rejected_reason ? (
              <p className="flex items-center gap-2 border-t px-3 py-2 text-xs text-sev-high"><AlertTriangle className="size-3.5" /> {preview.rejected_reason}</p>
            ) : (
              <ol className="divide-y border-t">
                {preview.steps.map((s) => (
                  <li key={s.seq} className="flex flex-col gap-1 px-3 py-2 text-xs">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-subtle">#{s.seq}</span>
                      <span className="font-medium">{s.agent_name}</span>
                      <ArrowRight className="size-3 text-subtle" />
                      <span className="font-mono text-[11px] text-muted-foreground">{s.task_type}</span>
                      {s.depends_on.length > 0 && <span className="text-[11px] text-subtle">after #{s.depends_on.join(", #")}</span>}
                      {s.missing_dependencies.length > 0 ? (
                        <Badge variant="warning">will block: {s.missing_dependencies.join(", ")}</Badge>
                      ) : <Badge variant="success">ready</Badge>}
                    </div>
                    <p className="text-muted-foreground">{s.rationale}</p>
                    {s.conditions.length > 0 && <p className="text-[11px] text-subtle">Only if: {s.conditions.join("; ")}</p>}
                  </li>
                ))}
              </ol>
            )}
          </div>
        )}

        <DialogFooter>
          <Button variant="outline" onClick={() => previewM.mutate()} disabled={previewM.isPending}>
            {previewM.isPending && <Loader2 className="size-4 animate-spin" />} Preview plan
          </Button>
          <Button onClick={() => submitM.mutate()} disabled={!preview || !!preview.rejected_reason || submitM.isPending}>
            {submitM.isPending && <Loader2 className="size-4 animate-spin" />} Submit to orchestrator
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
