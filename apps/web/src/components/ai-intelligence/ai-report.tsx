"use client"

import { useState, type ReactNode } from "react"

import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { Bot, ChevronDown, CircleHelp, ClipboardList, Info, ListChecks, Scale, Sparkles } from "lucide-react"

import { EvidenceRefs, type AIStepOutput } from "@/components/ai-intelligence/orchestration/ai-output"
import { formatDateTime } from "@/lib/format"
import { cn } from "@/lib/utils"

type Report = NonNullable<AIStepOutput["report"]> & { summary?: string; assessment?: string; confidence?: string }
export type AIReportData = AIStepOutput & {
  summary?: string; assessment?: string; report?: Report; method?: string; ai_used?: boolean
  verdict?: "true_positive" | "false_positive" | "benign" | "inconclusive"; verdict_rationale?: string; confidence?: string
  evidence?: { label: string; description: string; evidence_ids?: string[] }[]
  evidence_counts?: { primary: number; related: number }; limitations?: string[]
}

/** Plain-language label and tone for every assessment / verdict the agents produce. */
export const AI_ASSESSMENT: Record<string, { label: string; tone: string; chip: string }> = {
  likely_compromise: { label: "Likely compromise", tone: "text-sev-critical", chip: "border-sev-critical/40 bg-sev-critical/10 text-sev-critical" },
  likely_malicious: { label: "Likely malicious", tone: "text-sev-critical", chip: "border-sev-critical/40 bg-sev-critical/10 text-sev-critical" },
  suspicious_activity: { label: "Suspicious activity", tone: "text-sev-high", chip: "border-sev-high/40 bg-sev-high/10 text-sev-high" },
  suspicious: { label: "Suspicious", tone: "text-sev-high", chip: "border-sev-high/40 bg-sev-high/10 text-sev-high" },
  needs_investigation: { label: "Needs investigation", tone: "text-sev-high", chip: "border-sev-high/40 bg-sev-high/10 text-sev-high" },
  low_priority_review: { label: "Low priority", tone: "text-sev-medium", chip: "border-sev-medium/40 bg-sev-medium/10 text-sev-medium" },
  inconclusive: { label: "Inconclusive", tone: "text-sev-medium", chip: "border-sev-medium/40 bg-sev-medium/10 text-sev-medium" },
  insufficient_evidence: { label: "Insufficient evidence", tone: "text-sev-medium", chip: "border-sev-medium/40 bg-sev-medium/10 text-sev-medium" },
  benign_activity: { label: "Likely benign", tone: "text-emerald-500", chip: "border-emerald-500/40 bg-emerald-500/10 text-emerald-500" },
  likely_benign: { label: "Likely benign", tone: "text-emerald-500", chip: "border-emerald-500/40 bg-emerald-500/10 text-emerald-500" },
}
// status of the hypothesis, not of the threat: a supported hypothesis may be the benign one
const HYP_TONE: Record<string, string> = {
  supported: "border-primary/50 bg-primary/10 text-primary", weak: "border-sev-medium/40 bg-sev-medium/10 text-sev-medium",
  refuted: "border-border bg-muted text-muted-foreground line-through", untested: "border-border bg-muted text-muted-foreground",
}
const TIMELINE_FOLD = 8
const VERDICT_TEXT = { true_positive: "True positive", false_positive: "False positive", benign: "Benign", inconclusive: "Inconclusive" } as const
const VERDICT_BOX = {
  true_positive: "border-sev-critical/40 bg-sev-critical/5 text-sev-critical",
  false_positive: "border-emerald-500/40 bg-emerald-500/5 text-emerald-500",
  benign: "border-emerald-500/40 bg-emerald-500/5 text-emerald-500",
  inconclusive: "border-sev-medium/40 bg-sev-medium/5 text-sev-medium",
} as const

function when(t: string) {
  const ms = Date.parse(t)
  return Number.isNaN(ms) ? t : formatDateTime(new Date(ms).toISOString())
}

type TimelineItem = { time: string; evidence_id: string; description: string }
/** Consecutive events that say the same thing collapse into one row with a count and span. */
function groupTimeline(items: TimelineItem[]) {
  const key = (d: string) => d.replace(/\s*\([^)]*\)/g, "").replace(/[.\s]+$/, "").toLowerCase()
  const out: { first: string; last: string; description: string; ids: string[]; count: number }[] = []
  for (const t of items) {
    const prev = out.at(-1)
    if (prev && key(prev.description) === key(t.description)) {
      prev.last = t.time; prev.count += 1; prev.ids.push(t.evidence_id)
    } else out.push({ first: t.time, last: t.time, description: t.description.replace(/\s*\([^)]*\)\.?$/, "."), ids: [t.evidence_id], count: 1 })
  }
  return out
}

export function Clamp({ text, lines = 4 }: { text: string; lines?: number }) {
  const [open, setOpen] = useState(false)
  const long = text.length > 320
  return (
    <div>
      <p className={cn("text-[13px] leading-relaxed", long && !open && (lines === 3 ? "line-clamp-3" : "line-clamp-4"))}>{text}</p>
      {long && <button type="button" onClick={() => setOpen(!open)} className="mt-1 text-[11px] text-primary hover:underline">{open ? "Show less" : "Read more"}</button>}
    </div>
  )
}

function Label({ children, icon, count }: { children: ReactNode; icon: ReactNode; count?: number }) {
  return (
    <p className="mb-2 flex items-center gap-1.5 text-[10px] font-semibold tracking-wider text-subtle uppercase">
      {icon}{children}{count != null && <span className="rounded-full bg-muted px-1.5 py-px text-[10px] font-medium tracking-normal text-muted-foreground normal-case">{count}</span>}
    </p>
  )
}

/** A structured, readable AI report: verdict, summary, findings, timeline, hypotheses, ATT&CK, next steps. */
export function AIReport({ d, showSummary = true, showNextSteps = true }: { d: AIReportData; showSummary?: boolean; showNextSteps?: boolean }) {
  const r = d.report
  const refs = d.evidence_refs
  const [allEvents, setAllEvents] = useState(false)
  const events = r?.timeline ?? []
  const verdict = d.ai_assessment?.verdict ?? d.assessment
  const meta = verdict ? AI_ASSESSMENT[verdict] : undefined
  const confidence = r?.confidence ?? d.ai_assessment?.confidence
  const notes = [
    ...(d.ai_assessment?.false_positive_considerations ?? []).map((x) => ["False-positive consideration", x]),
    ...(d.limitations ?? []).map((x) => ["Limitation", x]),
    ...(d.validation ?? []).map((x) => ["Output check", x]),
  ]

  const findingsList = (list: NonNullable<AIReportData["evidence"]>) => (
    <ul className="grid gap-2">
      {list.map((e, i) => (
        <li key={i} className="flex items-start gap-2.5 rounded-lg border bg-background px-3 py-2.5">
          <span className={cn("mt-px w-[74px] shrink-0 rounded px-1.5 py-0.5 text-center text-[10px] font-semibold", e.label === "ai_inferred" ? "bg-violet-500/10 text-violet-500" : e.label === "correlated" ? "bg-sky-500/10 text-sky-500" : "bg-muted text-muted-foreground")}>
            {e.label === "ai_inferred" ? "AI inferred" : e.label.replace(/_/g, " ").replace(/^\w/, (c) => c.toUpperCase())}
          </span>
          <span className="min-w-0 text-[13px] leading-snug">{e.description}<EvidenceRefs ids={e.evidence_ids} refs={refs} max={4} /></span>
        </li>
      ))}
    </ul>
  )
  const groups = groupTimeline(events)
  const shownGroups = allEvents ? groups : groups.slice(0, TIMELINE_FOLD)
  const hyps = r?.hypotheses ?? []
  const mitre = r?.mitre_techniques
  const hasMitre = !!mitre && (mitre.observed.length > 0 || mitre.ai_suggested.length > 0)
  const tabs = [
    { key: "overview", label: "Overview", show: true },
    { key: "findings", label: `Findings${d.evidence?.length ? ` (${d.evidence.length})` : ""}`, show: !!d.evidence?.length },
    { key: "timeline", label: `Timeline${events.length ? ` (${events.length})` : ""}`, show: events.length > 0 },
    { key: "hypotheses", label: `Hypotheses${hyps.length ? ` (${hyps.length})` : ""}`, show: hyps.length > 0 },
    { key: "mitre", label: "ATT&CK", show: hasMitre },
  ].filter((t) => t.show)

  return (
    <div className="flex flex-col gap-4 text-xs" data-testid="ai-analysis">
      {showSummary && (d.summary || verdict) && (
        <div className="rounded-lg border bg-muted/25 p-3.5">
          <p className="mb-2 flex flex-wrap items-center gap-1.5">
            <span className="inline-flex items-center gap-1 rounded-md border border-primary/30 bg-primary/10 px-1.5 py-0.5 text-[10px] font-semibold text-primary">
              {d.ai_used === false ? <ListChecks className="size-3" /> : <Bot className="size-3" />}{d.ai_used === false ? `${(d.method ?? "rule-based").replace("_", "-")}, no AI` : "AI analysis"}
            </span>
            {verdict && <span className={cn("rounded-md border px-1.5 py-0.5 text-[10px] font-semibold", meta?.chip ?? "border-border bg-muted text-muted-foreground")}>{meta?.label ?? verdict.replace(/_/g, " ")}</span>}
            {confidence && <span className="rounded-md border px-1.5 py-0.5 text-[10px] text-muted-foreground">{confidence} confidence</span>}
            {d.evidence_counts && <span className="ml-auto text-[10px] text-subtle">{d.evidence_counts.primary} linked · {d.evidence_counts.related} related alerts</span>}
          </p>
          {d.summary && <Clamp text={d.summary} />}
        </div>
      )}

      <Tabs defaultValue="overview">
        {tabs.length > 1 && (
          <TabsList variant="line" className="h-auto min-h-9 w-full flex-wrap justify-start border-b">
            {tabs.map((t) => <TabsTrigger key={t.key} value={t.key} className="flex-none px-2.5 text-xs">{t.label}</TabsTrigger>)}
          </TabsList>
        )}

        <TabsContent value="overview" className="flex flex-col gap-4 pt-3">
          {d.verdict && (
            <section className={cn("rounded-lg border p-3", VERDICT_BOX[d.verdict])} data-testid="ai-verdict">
              <p className="flex flex-wrap items-center gap-2 text-[10px] font-semibold tracking-wider uppercase opacity-80"><Scale className="size-3.5" /> AI verdict{confidence && <span className="font-normal tracking-normal normal-case">· {confidence} confidence</span>}</p>
              <p className="mt-1 text-base font-semibold">{VERDICT_TEXT[d.verdict]}</p>
              {d.verdict_rationale && <p className="mt-1 text-[13px] leading-relaxed text-foreground/90">{d.verdict_rationale}</p>}
              {!!d.skills_applied?.length && <p className="mt-1.5 text-[11px] opacity-80">Methodology: {d.skills_applied.map((s) => s.name).join(", ")}</p>}
            </section>
          )}
          {d.evidence && d.evidence.length > 0 && (
            <section>
              <Label icon={<ListChecks className="size-3.5" />}>Key findings</Label>
              {findingsList(d.evidence.slice(0, 3))}
              {d.evidence.length > 3 && <p className="mt-1.5 text-[11px] text-subtle">{d.evidence.length - 3} more in the Findings tab.</p>}
            </section>
          )}
          {showNextSteps && (d.recommended_next_steps?.length || d.missing_evidence?.length) ? (
            <div className="grid gap-4 lg:grid-cols-2">
              {d.recommended_next_steps && d.recommended_next_steps.length > 0 && (
                <section>
                  <Label icon={<ClipboardList className="size-3.5" />} count={d.recommended_next_steps.length}>Recommended next steps</Label>
                  <ol className="space-y-1.5">
                    {d.recommended_next_steps.map((x, i) => (
                      <li key={i} className="flex gap-2 text-[13px] leading-snug"><span className="flex size-5 shrink-0 items-center justify-center rounded-full bg-primary/10 text-[10px] font-semibold text-primary">{i + 1}</span>{x}</li>
                    ))}
                  </ol>
                  <p className="mt-1.5 text-[10px] text-subtle">Recommendations only; nothing was executed.</p>
                </section>
              )}
              {d.missing_evidence && d.missing_evidence.length > 0 && (
                <section>
                  <Label icon={<CircleHelp className="size-3.5" />} count={d.missing_evidence.length}>Evidence still missing</Label>
                  <ul className="space-y-1.5">
                    {d.missing_evidence.map((m, i) => <li key={i} className="flex gap-2 text-[13px] leading-snug text-muted-foreground"><span className="mt-1.5 size-1.5 shrink-0 rounded-full bg-sev-medium" />{m}</li>)}
                  </ul>
                </section>
              )}
            </div>
          ) : null}
        </TabsContent>

        <TabsContent value="findings" className="pt-3">{d.evidence && findingsList(d.evidence)}</TabsContent>

        <TabsContent value="timeline" className="pt-3">
          <ol className="relative ml-1.5 space-y-3 border-l pl-4">
            {shownGroups.map((g, i) => (
              <li key={i} className="relative">
                <span className={cn("absolute top-1 -left-[21px] rounded-full border-2 border-card bg-primary", g.count > 1 ? "size-3" : "size-2.5")} aria-hidden />
                <p className="font-mono text-[11px] text-subtle" title={g.first}>{when(g.first)}{g.count > 1 && <> – {when(g.last).split(", ").at(-1)}</>}</p>
                <p className="text-[13px]">{g.description}{g.count > 1 && <span className="ml-1.5 rounded-full bg-primary/10 px-1.5 py-px text-[10px] font-semibold text-primary">×{g.count}</span>}<EvidenceRefs ids={g.ids} refs={refs} max={4} /></p>
              </li>
            ))}
          </ol>
          {groups.length > TIMELINE_FOLD && (
            <button type="button" className="mt-2 ml-5 text-[11px] text-primary hover:underline" onClick={() => setAllEvents(!allEvents)}>
              {allEvents ? "Show fewer" : `Show all ${groups.length} entries`}
            </button>
          )}
          {groups.length < events.length && <p className="mt-2 ml-5 text-[10px] text-subtle">{events.length} events; repeated consecutive events are grouped.</p>}
        </TabsContent>

        <TabsContent value="hypotheses" className="pt-3">
          <ul className="grid gap-2">
            {hyps.map((h, i) => (
              <li key={i} className="flex items-start gap-2.5 rounded-lg border bg-background px-3 py-2.5">
                <span className={cn("mt-px w-[74px] shrink-0 rounded border px-1.5 py-0.5 text-center text-[10px] font-semibold uppercase", HYP_TONE[h.status] ?? HYP_TONE.untested)}>{h.status}</span>
                <span className="min-w-0 text-[13px] leading-snug">{h.hypothesis}
                  {h.supporting_evidence_ids.length > 0 && <span className="block text-[11px] text-subtle">supported by<EvidenceRefs ids={h.supporting_evidence_ids} refs={refs} max={4} /></span>}
                  {h.contradicting_evidence_ids.length > 0 && <span className="block text-[11px] text-subtle">contradicted by<EvidenceRefs ids={h.contradicting_evidence_ids} refs={refs} max={4} /></span>}
                </span>
              </li>
            ))}
          </ul>
        </TabsContent>

        <TabsContent value="mitre" className="pt-3">
          {hasMitre && (
            <div className="flex flex-col gap-3">
              {mitre!.observed.length > 0 && <div><p className="mb-1.5 text-[11px] text-subtle">Reported by the source tools</p><div className="flex flex-wrap gap-1.5">{mitre!.observed.map((t) => <a key={t} href={`https://attack.mitre.org/techniques/${t.replace(".", "/")}/`} target="_blank" rel="noopener noreferrer" className="rounded-md border bg-background px-2 py-1 font-mono text-[11px] hover:bg-muted">{t}</a>)}</div></div>}
              {mitre!.ai_suggested.length > 0 && <div><p className="mb-1.5 text-[11px] text-subtle">Suggested by the AI (not reported by a tool)</p><div className="flex flex-wrap gap-1.5">{mitre!.ai_suggested.map((t) => <span key={t} className="rounded-md border border-dashed border-primary/50 px-2 py-1 font-mono text-[11px] text-primary">{t}</span>)}</div></div>}
            </div>
          )}
        </TabsContent>
      </Tabs>

      {(d.ai || notes.length > 0) && (
        <details className="group rounded-lg border bg-muted/20 px-3 py-2">
          <summary className="flex cursor-pointer list-none items-center gap-1.5 text-[11px] text-subtle">
            <Info className="size-3.5" />
            {d.ai ? <><Sparkles className="size-3 text-primary" /> {d.ai.provider} · <span className="font-mono">{d.ai.model}</span>{d.ai.pseudonymized && <> · {d.ai.entities_masked} values masked</>}</> : "Analysis details"}
            {notes.length > 0 && <span className="ml-1 rounded-full bg-muted px-1.5 text-[10px]">{notes.length} note{notes.length === 1 ? "" : "s"}</span>}
            <ChevronDown className="ml-auto size-3.5 transition-transform group-open:rotate-180" />
          </summary>
          <div className="mt-2 space-y-1 border-t pt-2 text-[11px] text-muted-foreground">
            {!!d.skills_applied?.length && <p><span className="text-subtle">Methodology from skills: </span>{d.skills_applied.map((s) => `${s.name} v${s.version}`).join(", ")}</p>}
            {notes.map(([k, v], i) => <p key={i} className={k === "Output check" ? "text-sev-medium" : undefined}><span className="text-subtle">{k}: </span>{v}</p>)}
          </div>
        </details>
      )}
    </div>
  )
}
