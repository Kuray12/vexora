"use client"

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import Link from "next/link"
import { useRouter } from "next/navigation"
import { ExternalLink, FolderSearch, Plus, X } from "lucide-react"
import { useState } from "react"
import { toast } from "sonner"

import { AlertStatusBadge, SeverityBadge, type AlertStatus } from "@/components/soc-operations/alerts/severity-badge"
import { StatusControl } from "@/components/soc-operations/alerts/status-control"
import { InvestigationStatusBadge } from "@/components/soc-operations/investigations/badges"
import { AddToInvestigationDialog, CreateInvestigationDialog } from "@/components/soc-operations/investigations/investigation-dialogs"
import { VirusTotalReports } from "@/components/threat-intel/virustotal-reports"
import { Badge } from "@/components/ui/badge"
import { RunForm } from "@/components/ai-intelligence/skills/skill-ui"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { ErrorState, LoadingState } from "@/components/ui/states"
import { api } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import { toastError } from "@/lib/hooks"
import type { Investigation } from "@/lib/investigations"
import { INPUT_ENTITY_TYPES, type InstalledSkill } from "@/lib/skills"
import type { Page } from "@/lib/types"
import type { ResponseAction } from "@/lib/response"
import { ActionDialog, ActionRows, RequestActionDialog } from "@/components/automation/response/response-ui"
import { formatDateTime, formatRelative } from "@/lib/format"
import type { AlertContext, AlertItem } from "@/lib/integrations"

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section className="border-t px-4 py-3">
      <h3 className="mb-1.5 text-[11px] font-medium tracking-wide text-subtle uppercase">{title}</h3>
      {children}
    </section>
  )
}

/** Right-hand investigation rail: built only from ingested data and agent results. */
export function AlertRail({ alert, onClose, onSelect }: {
  alert: AlertItem; onClose: () => void; onSelect: (id: string) => void
}) {
  const { can } = useAuth()
  const [dialog, setDialog] = useState<"create" | "add" | null>(null)
  const invs = useQuery({
    queryKey: ["investigations", "for-alert", alert.id],
    queryFn: () => api<Page<Investigation>>("/investigations", { query: { alert_id: alert.id, page_size: 10 } }),
    enabled: can("investigation.read"),
  })
  const ctx = useQuery({
    queryKey: ["alert", alert.id, "context"],
    queryFn: () => api<AlertContext>(`/alerts/${alert.id}/context`),
  })
  const t = ctx.data?.triage
  const inv = ctx.data?.investigation
  const steps = [...(inv?.recommended_next_steps ?? []), ...(t?.recommended_next_steps ?? [])]
  return (
    <aside className="flex flex-col rounded-lg border bg-card" aria-label="Alert investigation" data-testid="alert-rail">
      <div className="flex items-start gap-2 px-4 py-3">
        <div className="min-w-0 flex-1">
          <p className="flex flex-wrap items-center gap-1.5"><SeverityBadge severity={alert.severity} /><AlertStatusBadge status={alert.status} /></p>
          <h2 className="mt-1.5 text-sm font-semibold">{alert.title}</h2>
          <p className="mt-0.5 text-[11px] text-muted-foreground">
            {alert.connector_name ?? alert.source_vendor} · <span title={formatDateTime(alert.event_time)}>{formatRelative(alert.event_time)}</span>
            {alert.rule_id && <> · rule <span className="font-mono">{alert.rule_id}</span></>}
          </p>
        </div>
        <Button variant="ghost" size="icon-xs" aria-label="Close investigation panel" onClick={onClose}><X className="size-3.5" /></Button>
      </div>
      <div className="flex gap-3 px-4 pb-3 text-xs">
        <Link href={`/alerts/${alert.id}`} className="inline-flex items-center gap-1 text-primary hover:underline">Full details & raw evidence <ExternalLink className="size-3" /></Link>
        {alert.orchestration_run_id && can("ai.read") && <Link href={`/ai/executions/${alert.orchestration_run_id}`} className="text-primary hover:underline">Orchestration run</Link>}
        {can("attack_graph.read") && <Link href={`/attack-graph?alert=${alert.id}&hours=24`} className="text-primary hover:underline">Graph</Link>}
        {can("timeline.read") && <Link href={`/timeline?alert=${alert.id}&hours=24`} className="text-primary hover:underline">Timeline</Link>}
      </div>

      {can("skills.execute") && <AlertSkills alertId={alert.id} entities={[...(ctx.data?.entities ?? []), ...(alert.asset ? [{ type: "host", value: alert.asset }] : [])]} />}
      {can("detection.manage") && can("ai.execute") && <DraftRule alertId={alert.id} />}
      {(can("playbooks.read") || can("response.request")) && <AlertResponse alertId={alert.id} entities={[...(ctx.data?.entities ?? []), ...(alert.asset ? [{ type: "host", value: alert.asset }] : [])]} />}

      {can("investigation.read") && (
        <Section title="Investigations">
          {invs.data && invs.data.items.length > 0 ? (
            <ul className="mb-2 space-y-1">
              {invs.data.items.map((i) => (
                <li key={i.id} className="flex items-center gap-1.5 text-xs">
                  <FolderSearch className="size-3 text-subtle" />
                  <Link href={`/investigations/${i.id}`} className="line-clamp-1 flex-1 text-primary hover:underline"><span className="font-mono">{i.ref}</span> {i.title}</Link>
                  <InvestigationStatusBadge status={i.status} />
                </li>
              ))}
            </ul>
          ) : <p className="mb-2 text-xs text-muted-foreground">Not part of an investigation.</p>}
          {can("investigation.execute") && (
            <div className="flex flex-wrap gap-2">
              <Button size="xs" variant="outline" onClick={() => setDialog("create")}><Plus className="size-3" /> Open investigation</Button>
              <Button size="xs" variant="ghost" onClick={() => setDialog("add")}>Add to existing</Button>
            </div>
          )}
        </Section>
      )}

      <Section title="Status">
        {alert.status_reason && <p className="mb-2 text-[11px] text-muted-foreground">{alert.status_reason}{alert.status_updated_at && <> · {formatRelative(alert.status_updated_at)}</>}</p>}
        <StatusControl ids={[alert.id]} current={alert.status as AlertStatus} compact />
      </Section>

      {ctx.isPending ? <LoadingState /> : ctx.isError ? <ErrorState error={ctx.error} onRetry={() => void ctx.refetch()} /> : (
        <>
          <Section title="Assessment">
            {!t && !inv ? <p className="text-xs text-muted-foreground">{alert.orchestration_run_id ? "Triage has not completed yet." : alert.orchestration_note ?? "Not sent to the orchestrator (below the connector's severity threshold)."}</p> : (
              <div className="space-y-2 text-xs">
                {inv?.summary && (
                  <div>
                    <p className="flex items-center gap-1.5"><Badge variant={inv.ai_used ? "ai" : "outline"}>{inv.ai_used ? "AI investigation" : "Investigation"}</Badge><span className="font-mono text-[11px]">{inv.assessment}</span></p>
                    <p className="mt-1">{inv.summary}</p>
                  </div>
                )}
                {t?.summary && (
                  <div>
                    <p className="flex flex-wrap items-center gap-1.5">
                      <Badge variant={t.ai_used ? "ai" : "outline"}>{t.ai_used ? "AI triage" : "Rule-based triage"}</Badge>
                      {t.verdict && <span className="font-mono text-[11px]">{t.verdict}</span>}
                      {t.confidence && <span className="text-[11px] text-subtle">confidence {t.confidence}</span>}
                    </p>
                    <p className="mt-1">{t.summary}</p>
                  </div>
                )}
                {t && t.false_positive_considerations.length > 0 && <p className="text-[11px] text-muted-foreground">False-positive considerations: {t.false_positive_considerations.join("; ")}</p>}
              </div>
            )}
          </Section>

          {ctx.data.detections.length > 0 && (
            <Section title="Detections">
              <ul className="space-y-1.5" data-testid="alert-detections">
                {ctx.data.detections.map((d) => (
                  <li key={`${d.rule_kind}:${d.rule_id}`} className="text-xs">
                    <Link className="font-medium text-primary hover:underline" href={d.rule_kind === "library" ? `/detection?tab=library&rule=${d.rule_id}` : d.rule_kind === "analytic" ? "/detection?tab=analytics" : `/detection/rules/${d.rule_id}`}>{d.title}</Link>
                    {d.level && <span className="text-subtle"> · {d.level}</span>}
                    <span className="block text-muted-foreground">{d.rule_kind === "library" ? <>SigmaHQ rule by {d.author ?? "unknown author"} (DRL 1.1)</> : d.rule_kind === "analytic" ? "VEXORA analytic" : "Custom rule"}{!d.created_alert && " · matched this SIEM alert"}</span>
                    {d.details && <span className="block text-subtle">{Object.entries(d.details).filter(([k]) => !["kind", "group"].includes(k)).map(([k, v]) => `${k.replaceAll("_", " ")}: ${String(v)}`).join(" · ")}</span>}
                    {d.guidance && d.guidance.length > 0 && (
                      <div className="mt-1 rounded-sm border bg-muted/40 px-2 py-1" data-testid="analytic-guidance">
                        <p className="font-medium">Recommended response</p>
                        <ol className="ml-4 list-decimal">{d.guidance.map((g) => <li key={g}>{g}</li>)}</ol>
                      </div>
                    )}
                  </li>
                ))}
              </ul>
            </Section>
          )}

          {ctx.data.threat_intel && (
            <Section title="Threat intelligence">
              {ctx.data.threat_intel.length === 0 ? <p className="text-xs text-muted-foreground">No imported indicator matches this alert&apos;s entities (not proof that they are clean).</p> : (
                <ul className="space-y-1.5" data-testid="ti-matches">
                  {ctx.data.threat_intel.map((m) => (
                    <li key={m.indicator.id} className="rounded-sm border border-sev-critical/30 bg-sev-critical/5 px-2 py-1 text-xs">
                      <p className="font-mono">{m.indicator.type} {m.indicator.value}</p>
                      <p className="text-muted-foreground">{m.source.name}{m.indicator.threat && <> · {m.indicator.threat}</>}{m.indicator.confidence != null && <> · confidence {m.indicator.confidence}</>}{m.indicator.tlp && <> · {m.indicator.tlp.toUpperCase()}</>}</p>
                      {m.attributed_to && m.attributed_to.length > 0 && (
                        <p className="mt-0.5"><span className="text-subtle">Attributed by the source to </span>{m.attributed_to.map((x, i) => (
                          <span key={x.id}>{i > 0 && ", "}<Link className="font-medium text-primary hover:underline" href={`/intel/actors?id=${x.id}`}>{x.name}</Link></span>
                        ))}</p>
                      )}
                    </li>
                  ))}
                </ul>
              )}
            </Section>
          )}

          {ctx.data.ip_reputation && ctx.data.ip_reputation.length > 0 && (
            <Section title="IP reputation">
              <ul className="space-y-1" data-testid="ip-reputation">
                {ctx.data.ip_reputation.map((r) => (
                  <li key={`${r.source}:${r.ip}`} className="text-xs">
                    <span className="font-mono">{r.ip}</span>{" "}
                    <span className={(r.score ?? 0) >= 75 ? "font-semibold text-sev-critical" : (r.score ?? 0) >= 25 ? "text-sev-medium" : "text-muted-foreground"}>{r.score ?? "?"}% abuse confidence</span>
                    <span className="block text-subtle">{r.source} · {r.total_reports ?? 0} reports{r.country && <> · {r.country}</>}{r.isp && <> · {r.isp}</>} · checked {formatRelative(r.checked_at)}</span>
                  </li>
                ))}
              </ul>
            </Section>
          )}

          {ctx.data.virustotal && ctx.data.virustotal.length > 0 && (
            <Section title="VirusTotal">
              <VirusTotalReports reports={ctx.data.virustotal} />
            </Section>
          )}

          <Section title="Related entities">
            {ctx.data.entities.length === 0 ? <p className="text-xs text-muted-foreground">No entities were extracted from this alert.</p> : (
              <div className="flex flex-wrap gap-1">
                {ctx.data.entities.map((e) => <Badge key={`${e.type}:${e.value}`} variant="outline" className="font-mono"><span className="text-subtle">{e.type}</span>{e.value}</Badge>)}
              </div>
            )}
          </Section>

          <Section title="Recent related alerts (±24 h)">
            {ctx.data.related.length === 0 ? <p className="text-xs text-muted-foreground">No other alerts share a host, user or IP within 24 hours.</p> : (
              <ul className="space-y-1.5">
                {ctx.data.related.map((r) => (
                  <li key={r.id}>
                    <button type="button" onClick={() => onSelect(r.id)} className="w-full rounded-sm text-left hover:bg-muted/60">
                      <span className="flex items-center gap-1.5 text-xs"><SeverityBadge severity={r.severity} /><span className="line-clamp-1 flex-1">{r.title}</span></span>
                      <span className="text-[11px] text-subtle">{formatRelative(r.event_time)} · shares {r.shared_entities.map((e) => e.value).join(", ")}</span>
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </Section>

          <Section title="Recommended actions">
            {steps.length === 0 ? <p className="text-xs text-muted-foreground">No recommendations yet (triage has not produced any).</p> : (
              <>
                <ul className="list-disc space-y-1 pl-4 text-xs">{[...new Set(steps)].map((s) => <li key={s}>{s}</li>)}</ul>
                <p className="mt-1.5 text-[11px] text-subtle">Recommendations only; nothing is executed automatically.</p>
              </>
            )}
          </Section>
        </>
      )}
      {dialog === "create" && <CreateInvestigationDialog alertIds={[alert.id]} defaultTitle={alert.title} onClose={() => setDialog(null)} />}
      {dialog === "add" && <AddToInvestigationDialog alertIds={[alert.id]} onClose={() => setDialog(null)} />}
    </aside>
  )
}

function DraftRule({ alertId }: { alertId: string }) {
  const router = useRouter()
  const draft = useMutation({
    mutationFn: () => api<{ id: string }>("/detection/rules/draft-from-alert", { method: "POST", body: { alert_id: alertId } }),
    onSuccess: (r) => { toast.success("AI draft saved; review it before submitting"); router.push(`/detection/rules/${r.id}`) },
    onError: (e) => toastError(e),
  })
  return (
    <Section title="Detection engineering">
      <p className="mb-2 text-xs text-muted-foreground">Draft a Sigma rule for this behaviour with AI (one model call). It is saved as an unreviewed draft.</p>
      <Button size="xs" variant="outline" disabled={draft.isPending} onClick={() => draft.mutate()}>{draft.isPending ? "Drafting…" : "Draft detection rule"}</Button>
    </Section>
  )
}

function AlertSkills({ alertId, entities }: { alertId: string; entities: { type: string; value: string }[] }) {
  const skills = useQuery({ queryKey: ["skills"], queryFn: () => api<InstalledSkill[]>("/skills") })
  const [chosen, setChosen] = useState<{ skill: InstalledSkill; input: string; value: string } | null>(null)
  const options = (skills.data ?? [])
    .filter((s) => s.enabled && s.can_run)
    .flatMap((s) => {
      const [name, spec] = Object.entries(s.inputs)[0] ?? []
      if (!name || !spec) return []
      const types = INPUT_ENTITY_TYPES[spec.type]
      return entities.filter((e) => types.includes(e.type)).slice(0, 4).map((e) => ({ skill: s, input: name, value: e.value }))
    })
  if (!skills.data || options.length === 0) return null
  return (
    <Section title="Skills">
      <ul className="space-y-1" data-testid="alert-skills">
        {options.slice(0, 8).map((o) => (
          <li key={`${o.skill.id}:${o.value}`} className="flex items-center gap-2 text-xs">
            <span className="min-w-0 flex-1 truncate"><span className="font-medium">{o.skill.name}</span> <span className="font-mono text-subtle">{o.value}</span></span>
            <Button size="xs" variant="outline" onClick={() => setChosen(o)}>Run</Button>
          </li>
        ))}
      </ul>
      <Dialog open={chosen !== null} onOpenChange={(o) => !o && setChosen(null)}>
        <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-3xl">
          <DialogHeader><DialogTitle>{chosen?.skill.name}</DialogTitle></DialogHeader>
          {chosen && <RunForm key={`${chosen.skill.id}:${chosen.value}`} skill={chosen.skill} initial={{ [chosen.input]: chosen.value }} alertId={alertId} />}
        </DialogContent>
      </Dialog>
    </Section>
  )
}

function AlertResponse({ alertId, entities }: { alertId: string; entities: { type: string; value: string }[] }) {
  const { can } = useAuth()
  const qc = useQueryClient()
  const [requesting, setRequesting] = useState(false)
  const [open, setOpen] = useState<string | null>(null)
  const books = useQuery({ queryKey: ["response", "for-alert", alertId], queryFn: () => api<{ id: string; name: string; enabled: boolean }[]>(`/playbooks/for-alert/${alertId}`), enabled: can("playbooks.read") })
  const actions = useQuery({ queryKey: ["response", "actions", "alert", alertId], queryFn: () => api<Page<ResponseAction>>("/response/actions", { query: { alert_id: alertId, page_size: 20 } }), enabled: can("response.request") || can("response.approve") || can("response.execute") })
  const run = useMutation({
    mutationFn: (id: string) => api<{ summary: string }>(`/playbooks/${id}/run`, { method: "POST", body: { alert_id: alertId } }),
    onSuccess: (r) => { toast.success(r.summary); void qc.invalidateQueries({ queryKey: ["response"] }) },
    onError: (e) => toastError(e),
  })
  return (
    <Section title="Response">
      <div className="flex flex-col gap-2 text-xs" data-testid="alert-response">
        {books.data && books.data.length > 0 && (
          <ul className="space-y-1">
            {books.data.map((b) => (
              <li key={b.id} className="flex items-center gap-2">
                <span className="min-w-0 flex-1 truncate"><span className="font-medium">{b.name}</span> {b.enabled ? <span className="text-subtle">· runs automatically</span> : <span className="text-subtle">· disabled</span>}</span>
                {can("response.request") && <Button size="xs" variant="outline" disabled={run.isPending} onClick={() => run.mutate(b.id)}>Run</Button>}
              </li>
            ))}
          </ul>
        )}
        {actions.data && actions.data.items.length > 0 && <div className="rounded-md border"><ActionRows items={actions.data.items} onOpen={setOpen} /></div>}
        {can("response.request") && <Button size="xs" variant="outline" className="self-start" onClick={() => setRequesting(true)}>Request action</Button>}
        <p className="text-[11px] text-subtle">Playbooks only propose actions; each one needs approval before it runs.</p>
      </div>
      {requesting && <RequestActionDialog alertId={alertId} entities={entities} onClose={() => setRequesting(false)} />}
      {open && <ActionDialog id={open} onClose={() => setOpen(null)} />}
    </Section>
  )
}
