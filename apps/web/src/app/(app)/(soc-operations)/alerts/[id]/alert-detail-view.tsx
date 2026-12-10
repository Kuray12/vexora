"use client"

import { useQuery } from "@tanstack/react-query"
import Link from "next/link"
import { useParams } from "next/navigation"
import { ArrowLeft, ArrowUpRight } from "lucide-react"

import { AlertStatusBadge, SeverityBadge, type AlertStatus } from "@/components/soc-operations/alerts/severity-badge"
import { StatusControl } from "@/components/soc-operations/alerts/status-control"
import { PageHeader } from "@/components/layout/page-header"
import { RunStatusBadge } from "@/components/ai-intelligence/orchestration/status-badges"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Panel } from "@/components/ui/panel"
import { ErrorState, LoadingState } from "@/components/ui/states"
import { api } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import { formatDateTime, formatRelative } from "@/lib/format"
import type { AlertDetail } from "@/lib/integrations"
import type { RunStatus } from "@/lib/orchestration"

export function AlertDetailView() {
  const { id } = useParams<{ id: string }>()
  const { can } = useAuth()
  const q = useQuery({ queryKey: ["alerts", id], queryFn: () => api<AlertDetail>(`/alerts/${id}`) })
  if (q.isPending) return <LoadingState />
  if (q.isError) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />
  const a = q.data

  return (
    <>
      <Button variant="ghost" size="sm" asChild className="mb-3 -ml-2 text-muted-foreground">
        <Link href="/alerts"><ArrowLeft className="size-3.5" /> Alerts</Link>
      </Button>
      <PageHeader title={a.title} description={<span className="font-mono text-xs">{a.source_ref}</span>}
        meta={<span className="inline-flex gap-1"><SeverityBadge severity={a.severity} /><Badge variant="outline">{a.source_severity}</Badge><AlertStatusBadge status={a.status} /></span>}
        actions={can("alerts.close") && a.rule_id && (
          <Button variant="outline" size="sm" asChild>
            <Link href={`/triage?tab=patterns&rule_id=${encodeURIComponent(a.rule_id)}&asset=${encodeURIComponent(a.asset ?? "")}&source=${encodeURIComponent(a.source_vendor)}`}>Remember as pattern</Link>
          </Button>
        )} />

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_minmax(0,400px)]">
        <div className="flex flex-col gap-5">
          <Panel title="Source facts" description="Values exactly as received from the SIEM; nothing here is AI-generated">
            <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-[13px]">
              <dt className="text-muted-foreground">Event time</dt><dd>{formatDateTime(a.event_time)}</dd>
              <dt className="text-muted-foreground">Original timestamp</dt><dd className="font-mono text-xs">{a.event_time_raw ?? "missing in source"}</dd>
              <dt className="text-muted-foreground">Ingested</dt><dd>{formatDateTime(a.ingested_at)}</dd>
              <dt className="text-muted-foreground">Source</dt><dd>{a.source_vendor} / {a.source_product}{a.connector_name && <> · {a.connector_name}</>}</dd>
              <dt className="text-muted-foreground">Source alert ID</dt><dd className="font-mono text-xs">{a.source_alert_id ?? "—"}</dd>
              <dt className="text-muted-foreground">Rule</dt><dd><span className="font-mono">{a.rule_id ?? "—"}</span> · level {a.source_level ?? "?"}</dd>
              <dt className="text-muted-foreground">Rule groups</dt><dd className="flex flex-wrap gap-1">{a.rule_groups.map((g) => <Badge key={g} variant="secondary" className="font-mono">{g}</Badge>)}</dd>
              <dt className="text-muted-foreground">Category</dt><dd>{a.category}</dd>
              <dt className="text-muted-foreground">Asset</dt><dd className="font-mono">{a.asset ?? "—"}</dd>
              {a.prescore != null && <><dt className="text-muted-foreground">Pre-score</dt><dd><span className="font-medium tabular">{a.prescore}</span>/100 <span className="text-xs text-muted-foreground">({(a.prescore_reasons ?? []).join("; ")})</span></dd></>}
              <dt className="text-muted-foreground">MITRE ATT&CK</dt>
              <dd className="flex flex-wrap gap-1">{a.mitre_techniques.length ? a.mitre_techniques.map((t) => <Badge key={t} variant="outline" className="font-mono">{t}</Badge>) : "none tagged by source rule"}
                {a.mitre_tactics.length > 0 && <span className="text-xs text-muted-foreground">({a.mitre_tactics.join(", ")})</span>}</dd>
            </dl>
          </Panel>
          <Panel title={`Raw source document${a.raw_truncated ? " (truncated)" : ""}`} description="Stored as evidence (max 64 KB)">
            <pre className="max-h-[480px] overflow-auto rounded-md border bg-muted p-3 font-mono text-[11px]">{JSON.stringify(a.raw, null, 2)}</pre>
          </Panel>
        </div>
        <div className="flex flex-col gap-5">
          <Panel title="Status">
            {a.status_reason && <p className="mb-2 text-xs text-muted-foreground">{a.status_reason}{a.status_updated_at && <> · {formatRelative(a.status_updated_at)}</>}</p>}
            <StatusControl ids={[a.id]} current={a.status as AlertStatus} />
          </Panel>
          <Panel title="Orchestration">
            {a.orchestration_run_id ? (
              <div className="flex flex-col gap-2 text-xs">
                <span className="flex items-center gap-2">{a.orchestration_status && <RunStatusBadge status={a.orchestration_status as RunStatus} />}</span>
                {can("ai.read") && <Button variant="outline" size="sm" asChild className="self-start"><Link href={`/ai/executions/${a.orchestration_run_id}`}>Open orchestration run <ArrowUpRight className="size-3.5" /></Link></Button>}
              </div>
            ) : <p className="text-xs text-muted-foreground">{a.orchestration_note ?? "Not sent to the orchestrator: severity below the connector's threshold."}</p>}
          </Panel>
          <Panel title="Entities" description="Extracted from structured source fields">
            {a.entities.length === 0 ? <p className="text-xs text-muted-foreground">None</p> : (
              <ul className="flex flex-col gap-1 text-xs">{a.entities.map((e) => (
                <li key={`${e.type}:${e.value}`} className="flex gap-2"><Badge variant="secondary" className="w-16 justify-center">{e.type}</Badge><span className="font-mono break-all">{e.value}</span></li>
              ))}</ul>
            )}
          </Panel>
          <Panel title="Derived signals" description="Deterministic, from structured fields; input to orchestrator routing">
            {a.signals.length === 0 ? <p className="text-xs text-muted-foreground">None</p> : <div className="flex flex-wrap gap-1">{a.signals.map((s) => <Badge key={s} variant="outline" className="font-mono">{s}</Badge>)}</div>}
          </Panel>
        </div>
      </div>
    </>
  )
}
