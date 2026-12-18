"use client"

import Link from "next/link"
import { useState } from "react"
import { EyeOff, Sparkles } from "lucide-react"

import { Badge } from "@/components/ui/badge"
import { useAuth } from "@/lib/auth"

export interface AIStepOutput {
  ai?: { invocation_id: string; provider: string; model: string; pseudonymized: boolean; entities_masked: number }
  ai_assessment?: { verdict: string; confidence: string; false_positive_considerations: string[] }
  report?: {
    confidence: string
    timeline: { time: string; evidence_id: string; description: string; alert_id?: string }[]
    hypotheses: { hypothesis: string; status: string; supporting_evidence_ids: string[]; contradicting_evidence_ids: string[] }[]
    mitre_techniques?: { observed: string[]; ai_suggested: string[] }
  }
  evidence_refs?: Record<string, string>
  recommended_next_steps?: string[]
  missing_evidence?: string[]
  validation?: string[]
  skills_applied?: { key: string; name: string; version: string; source: string }[]
}

/** Evidence id (A1) → link to the alert it refers to. Long lists fold after the first few. */
export function EvidenceRefs({ ids, refs, max = 6 }: { ids?: string[]; refs?: Record<string, string>; max?: number }) {
  const [all, setAll] = useState(false)
  if (!ids?.length) return null
  const shown = all ? ids : ids.slice(0, max)
  return (
    <span className="ml-1 inline-flex flex-wrap gap-1 align-middle">
      {shown.map((i) => refs?.[i]
        ? <Link key={i} href={`/alerts/${refs[i]}`} className="rounded-sm border px-1 font-mono text-[10px] text-primary hover:underline">{i}</Link>
        : <span key={i} className="rounded-sm border px-1 font-mono text-[10px]">{i}</span>)}
      {ids.length > max && (
        <button type="button" onClick={() => setAll(!all)} className="rounded-sm px-1 text-[10px] text-muted-foreground hover:bg-muted hover:text-foreground">
          {all ? "less" : `+${ids.length - max} more`}
        </button>
      )}
    </span>
  )
}

export function AIOutput({ out }: { out: AIStepOutput }) {
  const { can } = useAuth()
  if (!out.ai) return null
  const r = out.report
  return (
    <div className="mt-2 space-y-2 border-t pt-2 text-[11px]" data-testid="ai-output">
      <p className="flex flex-wrap items-center gap-1.5 text-subtle">
        <Sparkles className="size-3 text-primary" /> {out.ai.provider} · <span className="font-mono">{out.ai.model}</span>
        {out.ai_assessment && <> · verdict <Badge variant="secondary" className="font-mono">{out.ai_assessment.verdict}</Badge> confidence {out.ai_assessment.confidence}</>}
        {r && <> · confidence {r.confidence}</>}
        {out.ai.pseudonymized && <span className="inline-flex items-center gap-1"><EyeOff className="size-3" /> {out.ai.entities_masked} values masked before sending</span>}
      </p>
      {!!out.skills_applied?.length && (
        <p className="text-subtle" data-testid="skills-applied">Methodology from skills: {out.skills_applied.map((s) => can("ai.settings")
          ? <Link key={s.key} href="/ai/settings?tab=skills" className="mr-1 text-primary hover:underline">{s.name} v{s.version}</Link>
          : <span key={s.key} className="mr-1">{s.name} v{s.version}</span>)}</p>
      )}
      {r && r.timeline.length > 0 && (
        <div>
          <p className="font-medium text-muted-foreground">Timeline</p>
          <ol className="mt-0.5 space-y-0.5">
            {r.timeline.map((t, i) => (
              <li key={i}><span className="font-mono text-subtle">{t.time}</span> {t.description}<EvidenceRefs ids={[t.evidence_id]} refs={out.evidence_refs} /></li>
            ))}
          </ol>
        </div>
      )}
      {r && r.hypotheses.length > 0 && (
        <div>
          <p className="font-medium text-muted-foreground">Hypotheses</p>
          <ul className="mt-0.5 space-y-0.5">
            {r.hypotheses.map((h, i) => (
              <li key={i}><Badge variant="outline" className="mr-1 font-mono">{h.status}</Badge>{h.hypothesis}
                {h.supporting_evidence_ids.length > 0 && <> · for<EvidenceRefs ids={h.supporting_evidence_ids} refs={out.evidence_refs} /></>}
                {h.contradicting_evidence_ids.length > 0 && <> · against<EvidenceRefs ids={h.contradicting_evidence_ids} refs={out.evidence_refs} /></>}
              </li>
            ))}
          </ul>
        </div>
      )}
      {r?.mitre_techniques && (r.mitre_techniques.observed.length > 0 || r.mitre_techniques.ai_suggested.length > 0) && (
        <p><span className="text-subtle">MITRE ATT&amp;CK: </span>
          {r.mitre_techniques.observed.map((t) => <Badge key={t} variant="outline" className="mr-1 font-mono">{t}</Badge>)}
          {r.mitre_techniques.ai_suggested.map((t) => <Badge key={t} variant="ai" className="mr-1 font-mono" title="Suggested by the AI, not reported by the source tool">{t} · AI</Badge>)}
        </p>
      )}
      {out.ai_assessment && out.ai_assessment.false_positive_considerations.length > 0 && (
        <p><span className="text-subtle">False-positive considerations: </span>{out.ai_assessment.false_positive_considerations.join("; ")}</p>
      )}
      {out.recommended_next_steps && out.recommended_next_steps.length > 0 && (
        <div>
          <p className="font-medium text-muted-foreground">Recommended next steps <span className="font-normal text-subtle">(recommendations only, nothing was executed)</span></p>
          <ul className="mt-0.5 list-disc space-y-0.5 pl-4">{out.recommended_next_steps.map((s) => <li key={s}>{s}</li>)}</ul>
        </div>
      )}
      {out.missing_evidence && out.missing_evidence.length > 0 && (
        <p><span className="text-subtle">Missing evidence: </span>{out.missing_evidence.join("; ")}</p>
      )}
      {out.validation && out.validation.length > 0 && (
        <p className="text-sev-medium" title="Checks VEXORA applied to the model output">Output checks: {out.validation.join("; ")}</p>
      )}
    </div>
  )
}
