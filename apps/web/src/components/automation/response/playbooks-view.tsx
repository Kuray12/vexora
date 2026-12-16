"use client"

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import Link from "next/link"
import { BookOpen, ExternalLink, ListChecks, Search, ShieldCheck, Zap } from "lucide-react"
import { useState } from "react"
import { toast } from "sonner"

import { PageHeader } from "@/components/layout/page-header"
import { Badge } from "@/components/ui/badge"
import { Panel } from "@/components/ui/panel"
import { ErrorState, LoadingState } from "@/components/ui/states"
import { Switch } from "@/components/ui/switch"
import { api } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import { formatDateTime, formatRelative } from "@/lib/format"
import { toastError } from "@/lib/hooks"
import type { PlaybookInfo, PlaybookRunInfo } from "@/lib/response"
import { safeHref } from "@/lib/safe-href"

function trigger(p: PlaybookInfo): string {
  const t = p.definition.trigger
  const parts = []
  if (t.signals_any.length) parts.push(`signals: ${t.signals_any.join(", ")}`)
  if (t.categories.length) parts.push(`category: ${t.categories.join(", ")}`)
  if (t.ti_match) parts.push("an entity matches threat intelligence")
  const kw = t.keywords_any ?? []
  const words = kw.length ? `the alert mentions ${kw.slice(0, 6).map((k) => `“${k}”`).join(", ")}${kw.length > 6 ? ` (+${kw.length - 6} more)` : ""}` : ""
  const base = parts.join(" or ")
  return `${base && words ? `${base}, and ${words}` : base || words} · severity ≥ ${t.min_severity}`
}

function Procedure({ p }: { p: PlaybookInfo }) {
  const phases = p.definition.procedure ?? []
  const refs = p.definition.references ?? []
  if (!phases.length && !refs.length) return null
  return (
    <details className="group rounded-md border bg-muted/30 px-2.5 py-1.5 text-xs" data-testid={`procedure-${p.key}`}>
      <summary className="flex cursor-pointer list-none items-center gap-1.5 font-medium">
        <ListChecks className="size-3.5 text-muted-foreground" /> Response procedure · {phases.length} phase{phases.length === 1 ? "" : "s"}
        <span className="ml-auto text-[11px] font-normal text-subtle group-open:hidden">show</span>
      </summary>
      <ol className="mt-2 flex flex-col gap-2">
        {phases.map((ph, i) => (
          <li key={ph.title}>
            <p className="flex flex-wrap items-center gap-1.5 font-medium">
              <span className="flex size-4 items-center justify-center rounded-full border text-[10px]">{i + 1}</span>{ph.title}
              {ph.within && <span className="rounded-full border px-1.5 text-[10px] font-normal text-muted-foreground">{/^\d/.test(ph.within) ? `within ${ph.within}` : ph.within}</span>}
            </p>
            <ul className="ml-5 mt-0.5 list-disc text-muted-foreground">{ph.steps.map((s) => <li key={s}>{s}</li>)}</ul>
          </li>
        ))}
      </ol>
      {refs.length > 0 && (
        <div className="mt-2 flex flex-col gap-0.5 border-t pt-1.5">
          {refs.map((r) => (
            <a key={r.url} href={safeHref(r.url)} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-primary hover:underline">
              <BookOpen className="size-3" />{r.title}<ExternalLink className="size-3" />
            </a>
          ))}
        </div>
      )}
      {p.definition.attribution && <p className="mt-1.5 text-[10px] leading-relaxed text-subtle">{p.definition.attribution}</p>}
    </details>
  )
}

export function PlaybooksView() {
  const { can } = useAuth()
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ["response", "playbooks"], queryFn: () => api<PlaybookInfo[]>("/playbooks"), refetchInterval: 30_000 })
  const runs = useQuery({ queryKey: ["response", "playbook-runs"], queryFn: () => api<PlaybookRunInfo[]>("/playbooks/runs"), refetchInterval: 30_000 })
  const [busy, setBusy] = useState<string | null>(null)
  const toggle = useMutation({
    mutationFn: ({ id, enabled }: { id: string; enabled: boolean }) => { setBusy(id); return api<PlaybookInfo>(`/playbooks/${id}/enabled`, { method: "PUT", body: { enabled } }) },
    onSuccess: (p) => { toast.success(p.enabled ? `${p.name} enabled` : `${p.name} disabled`); void qc.invalidateQueries({ queryKey: ["response", "playbooks"] }) },
    onError: (e) => toastError(e),
    onSettled: () => setBusy(null),
  })
  return (
    <>
      <PageHeader title="Playbooks"
        description="Vendor-neutral response playbooks. An enabled playbook runs on new matching alerts: it gathers evidence automatically and proposes actions on every connected EDR and firewall that supports them. Proposed actions always wait for approval; nothing is executed by a playbook." />
      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_380px]">
        <div className="grid content-start gap-3 lg:grid-cols-2" data-testid="playbook-list">
          {q.isPending ? <LoadingState /> : q.isError ? <ErrorState error={q.error} /> : q.data.map((p) => (
            <div key={p.id} className="flex min-w-0 flex-col gap-2 rounded-lg border bg-card p-3" data-testid={`playbook-${p.key}`}>
              <div className="flex items-start gap-2">
                <div className="min-w-0 flex-1">
                  <p className="flex flex-wrap items-center gap-1.5 text-sm font-medium">{p.name}<Badge variant="outline">{p.source === "builtin" ? "VEXORA" : "custom"} v{p.version}</Badge>{p.key.startsWith("owasp-") && <Badge variant="outline" className="gap-1"><ShieldCheck className="size-3" />OWASP</Badge>}</p>
                  <p className="text-xs text-muted-foreground">{p.description}</p>
                </div>
                <Switch checked={p.enabled} disabled={!can("playbooks.manage") || busy === p.id} aria-label={`Enable ${p.name}`} onCheckedChange={(v) => toggle.mutate({ id: p.id, enabled: v })} />
              </div>
              <p className="text-[11px] text-subtle">When: {trigger(p)}</p>
              <ol className="flex flex-col gap-0.5 text-xs">
                {p.definition.steps.map((s) => (
                  <li key={s.id} className="flex items-start gap-1.5">
                    {s.kind === "enrich" ? <Search className="mt-0.5 size-3 shrink-0 text-muted-foreground" /> : <Zap className="mt-0.5 size-3 shrink-0 text-sev-high" />}
                    <span className="min-w-0">
                      {s.title}
                      {s.kind === "action" && <span className="text-subtle"> (approval)</span>}
                      {s.only_public && <span className="text-subtle"> · public only</span>}
                      {s.only_malicious && <span className="text-subtle"> · TI match only</span>}
                    </span>
                  </li>
                ))}
              </ol>
              {/* Only gaps are shown: an action step no connector can carry out. */}
              {p.readiness.some((r) => !r.connectors.length) && (
                <div className="flex flex-wrap gap-1 border-t pt-2 text-[11px]">
                  {p.readiness.filter((r) => !r.connectors.length).map((r) => <Badge key={r.step} variant="warning">{r.label}: no connector</Badge>)}
                </div>
              )}
              {p.definition.guidance && <p className="text-[11px] text-muted-foreground">Analyst note: {p.definition.guidance}</p>}
              <Procedure p={p} />
              <p className="text-[11px] text-subtle">{p.runs} run{p.runs === 1 ? "" : "s"}{p.last_run_at && <> · last {formatRelative(p.last_run_at)}</>}</p>
            </div>
          ))}
        </div>
        <Panel title="Recent runs" description="Automatic and manual runs; proposed actions are in Response Actions.">
          {runs.isPending ? <LoadingState /> : runs.isError ? <ErrorState error={runs.error} /> : runs.data.length === 0 ? <p className="text-xs text-muted-foreground">No runs yet.</p> : (
            <ul className="flex flex-col gap-2 text-xs" data-testid="playbook-runs">
              {runs.data.map((r) => (
                <li key={r.id} className="rounded-sm border p-2">
                  <p className="font-medium">{q.data?.find((p) => p.id === r.playbook_id)?.name ?? r.playbook_key} <span className="text-subtle">· {r.trigger}</span></p>
                  <p className="text-muted-foreground">{r.summary}</p>
                  <p className="text-subtle" title={formatDateTime(r.created_at)}>{formatRelative(r.created_at)}{r.alert_id && <> · <Link className="text-primary hover:underline" href={`/alerts/${r.alert_id}`}>alert</Link></>}</p>
                </li>
              ))}
            </ul>
          )}
        </Panel>
      </div>
    </>
  )
}
