"use client"

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import Link from "next/link"
import { useParams, useRouter } from "next/navigation"
import { ArrowLeft, CheckCircle2, KeyRound, Loader2, PlugZap, RefreshCw, Trash2, XCircle } from "lucide-react"
import { useState } from "react"
import { toast } from "sonner"

import { HealthBadge } from "@/components/soc-operations/alerts/severity-badge"
import { ConfirmDialog } from "@/components/common/confirm-dialog"
import { PageHeader } from "@/components/layout/page-header"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Panel } from "@/components/ui/panel"
import { EmptyState, ErrorState, LoadingState } from "@/components/ui/states"
import { BlocklistFeedPanel } from "@/components/integrations/blocklist-feed"
import { EditConnectorButton } from "@/components/integrations/connector-edit"
import { Switch } from "@/components/ui/switch"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { api } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import { formatDateTime, formatRelative } from "@/lib/format"
import { toastError } from "@/lib/hooks"
import { useVendors } from "@/components/integrations/vendor-fields"
import { endpointSummary, vendorLabel, type Connector, type ConnectorTestResult, type SyncJob, ACTION_KINDS, KIND_PAGE, type ConnectorKind } from "@/lib/integrations"
import type { Page } from "@/lib/types"

export function ConnectorDetailView() {
  const { id } = useParams<{ id: string }>()
  const { can } = useAuth()
  const qc = useQueryClient()
  const router = useRouter()
  const manage = can("integrations.update")
  const [del, setDel] = useState(false)
  const [retrust, setRetrust] = useState(false)

  const q = useQuery({ queryKey: ["connectors", id], queryFn: () => api<Connector>(`/integrations/connectors/${id}`), refetchInterval: 5_000 })
  const jobs = useQuery({ queryKey: ["connectors", id, "jobs"], queryFn: () => api<Page<SyncJob>>(`/integrations/connectors/${id}/jobs`, { query: { page_size: 20 } }), refetchInterval: 5_000 })
  const vendors = useVendors((q.data?.kind ?? "siem") as ConnectorKind)
  const store = q.data?.kind === "storage"
  const action = store || ACTION_KINDS.includes((q.data?.kind ?? "siem") as ConnectorKind)
  const importing = q.data?.config.ingest_alerts === "on" || q.data?.config.ingest_alerts === "syslog"
  const refresh = () => { void qc.invalidateQueries({ queryKey: ["connectors"] }) }

  const test = useMutation({
    mutationFn: () => api<ConnectorTestResult>(`/integrations/connectors/${id}/test`, { method: "POST" }),
    onSuccess: (r) => {
      refresh()
      if (r.ok) toast.success("Connection test passed")
      else toast.error("Connection test failed")
    },
    onError: (e) => toastError(e),
  })
  const patch = useMutation({
    mutationFn: (body: object) => api<Connector>(`/integrations/connectors/${id}`, { method: "PATCH", body }),
    onSuccess: () => { refresh(); toast.success("Connector updated") },
    onError: (e) => toastError(e),
  })
  const sync = useMutation({
    mutationFn: () => api<Connector>(`/integrations/connectors/${id}/sync`, { method: "POST" }),
    onSuccess: () => { refresh(); toast.success("Sync requested; the worker starts it within seconds") },
    onError: (e) => toastError(e),
  })

  if (q.isPending) return <LoadingState />
  if (q.isError) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />
  const c = q.data
  const result = c.last_test_result
  const spec = vendors.data?.find((v) => v.vendor === c.vendor && v.product === c.product)
  const credFields = spec?.fields.filter((f) => f.target === "credentials") ?? []
  const host = c.config.url ? c.config.url.replace(/^https:\/\//, "").split("/")[0] : ""

  return (
    <>
      <Button variant="ghost" size="sm" asChild className="mb-3 -ml-2 text-muted-foreground">
        <Link href={KIND_PAGE[c.kind as ConnectorKind]?.href ?? "/integrations/siem"}><ArrowLeft className="size-3.5" /> {KIND_PAGE[c.kind as ConnectorKind]?.label ?? "SIEM Connectors"}</Link>
      </Button>
      <PageHeader
        title={c.name}
        description={<span className="text-xs"><span className="text-muted-foreground">{vendorLabel(vendors.data, c)}</span> · <span className="font-mono">{endpointSummary(c)}</span></span>}
        meta={<span className="inline-flex gap-1"><HealthBadge health={c.health} enabled={c.enabled} />
          {c.validated ? <Badge variant="success">Validated</Badge> : <Badge variant="warning">Not validated</Badge>}</span>}
        actions={manage && (
          <>
            <Button variant="outline" onClick={() => test.mutate()} disabled={test.isPending}>
              {test.isPending ? <Loader2 className="size-4 animate-spin" /> : <PlugZap className="size-4" />} Test connection
            </Button>
            <Button variant="outline" onClick={() => sync.mutate()} disabled={!c.enabled || sync.isPending}><RefreshCw className="size-4" /> {action ? "Check health now" : "Sync now"}</Button>
            {spec && <EditConnectorButton c={c} spec={spec} size="default" />}
          </>
        )}
      />
      {c.last_error && <p className="mb-4 rounded-md border border-sev-critical/30 bg-sev-critical/10 px-3 py-2 text-xs text-sev-critical">Last error: {c.last_error}</p>}

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_minmax(0,380px)]">
        <div className="flex flex-col gap-5">
          <Panel title="Connection test" description={c.last_test_at ? `Last run ${formatRelative(c.last_test_at)}` : "Not yet tested"}>
            {!result ? <p className="text-sm text-muted-foreground">Run a connection test to validate reachability, TLS, credentials and read permission.</p> : (
              <ul className="flex flex-col gap-2" data-testid="test-checks">
                {result.checks.map((ch) => (
                  <li key={ch.key} className="flex items-start gap-2 text-[13px]">
                    {ch.ok ? <CheckCircle2 className="mt-0.5 size-4 shrink-0 text-sev-low" /> : <XCircle className="mt-0.5 size-4 shrink-0 text-sev-critical" />}
                    <div className="min-w-0"><p className="font-medium">{ch.label}</p><p className="break-words text-xs text-muted-foreground">{ch.detail}</p></div>
                  </li>
                ))}
              </ul>
            )}
          </Panel>

          <Panel title={action ? (importing ? "Alert imports" : "Health checks") : "Sync history"} bodyClassName="p-0">
            {jobs.isPending ? <LoadingState /> : jobs.isError ? <ErrorState error={jobs.error} /> : jobs.data.items.length === 0 ? <EmptyState title={action ? "No health check yet" : "No sync yet"}>{action ? "Enable the connector; its connection is re-tested every interval." : "Enable the connector to start syncing."}</EmptyState> : (
              <div className="overflow-x-auto">
                <Table>
                  <TableHeader><TableRow>
                    <TableHead>Started</TableHead><TableHead>Status</TableHead><TableHead className="text-right">Fetched</TableHead>
                    <TableHead className="text-right">New</TableHead><TableHead className="text-right">Duplicates</TableHead>
                    <TableHead className="text-right">Orchestrated</TableHead><TableHead>Error</TableHead>
                  </TableRow></TableHeader>
                  <TableBody>
                    {jobs.data.items.map((j) => (
                      <TableRow key={j.id}>
                        <TableCell className="text-xs whitespace-nowrap" title={formatDateTime(j.started_at)}>{formatRelative(j.started_at)} <span className="text-subtle">· {j.trigger}</span></TableCell>
                        <TableCell>{j.status === "succeeded" ? <Badge variant="success">succeeded</Badge> : j.status === "failed" ? <Badge variant="critical">failed</Badge> : <Badge variant="outline">running</Badge>}</TableCell>
                        <TableCell className="tabular text-right">{j.fetched}</TableCell>
                        <TableCell className="tabular text-right">{j.inserted}</TableCell>
                        <TableCell className="tabular text-right">{j.duplicates}</TableCell>
                        <TableCell className="tabular text-right">{j.runs_created}</TableCell>
                        <TableCell className="max-w-64 truncate text-xs text-sev-critical" title={j.error ?? undefined}>{j.error}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
            )}
          </Panel>
        </div>

        <div className="flex flex-col gap-5">
          {c.config.response_mode && <BlocklistFeedPanel connectorId={c.id} manage={manage} />}
          <Panel title={store ? "Object storage" : action ? "Response actions" : "Synchronisation"}>
            <div className="flex items-center justify-between rounded-md border px-3 py-2">
              <div><p className="text-[13px]">{store ? "Active storage provider" : action ? "Available for response actions" : "Sync enabled"}</p><p className="text-[11px] text-muted-foreground">Requires a passing connection test.</p></div>
              <Switch checked={c.enabled} disabled={!manage || patch.isPending} aria-label={store ? "Active storage provider" : action ? "Available for response actions" : "Sync enabled"} onCheckedChange={(v) => patch.mutate({ enabled: v })} />
            </div>
            {store && <p className="mt-2 text-xs text-muted-foreground">New evidence and reports are written here, encrypted by VEXORA. Objects already stored stay readable from the provider that holds them; a provider holding objects cannot be deleted.</p>}
            {action && !store && spec && (spec.capabilities.length > 0 && c.config.response_mode !== "none"
              ? <p className="mt-2 text-xs text-muted-foreground">Supports: {spec.capabilities.join(", ")}. Each action needs a request, a second person&apos;s approval and an explicit execution.</p>
              : <p className="mt-2 text-xs text-muted-foreground">Alert import only: this connector has no response actions.</p>)}
            {action && spec?.ingests_alerts && (
              <p className="mt-2 text-xs" data-testid="alert-import">
                Alert import: {importing
                  ? <>{c.config.ingest_alerts === "syslog" ? <>by syslog from {c.config.syslog_sources ?? "—"}</> : "on, from the product API"}, from severity {c.config.ingest_min_severity} · {c.alerts_total} alerts{c.alerts_total > 0 && <Link className="ml-2 text-primary hover:underline" href={`/alerts?connector=${c.id}`}>view</Link>}</>
                  : <span className="text-muted-foreground">off (enable it in the connector settings if these alerts do not already reach VEXORA through your SIEM)</span>}
              </p>
            )}
            {!action && <dl className="mt-3 grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-xs">
              {c.kind === "threat_intel"
                ? <><dt className="text-muted-foreground">Records imported</dt><dd className="tabular">{c.indicators_total}{c.indicators_total > 0 && !["kev", "epss"].includes(c.product) && <Link className="ml-2 text-primary hover:underline" href={`/intel/iocs?source=${c.id}`}>view</Link>}</dd></>
                : <><dt className="text-muted-foreground">Alerts ingested</dt><dd className="tabular">{c.alerts_total}{c.alerts_total > 0 && <Link className="ml-2 text-primary hover:underline" href={`/alerts?connector=${c.id}`}>view</Link>}</dd></>}
              <dt className="text-muted-foreground">Interval</dt><dd>{c.sync_interval_seconds}s</dd>
              <dt className="text-muted-foreground">Last success</dt><dd>{formatDateTime(c.last_success_at)}</dd>
              <dt className="text-muted-foreground">Next sync</dt><dd>{c.enabled ? formatDateTime(c.next_sync_at) : "—"}</dd>
              <dt className="text-muted-foreground">Cursor</dt><dd>{c.cursor.max_ms ? formatDateTime(new Date(c.cursor.max_ms).toISOString()) : c.cursor.since ? formatDateTime(c.cursor.since) : "initial look-back"}</dd>
              {c.kind === "siem" && <><dt className="text-muted-foreground">Import filter</dt><dd data-testid="import-filter">{importFilter(c.config as Record<string, unknown>)}</dd></>}
              {c.kind === "siem" && <><dt className="text-muted-foreground">Orchestrate from</dt><dd>{c.config.orchestrate_min_severity}</dd></>}
              {c.vendor === "wazuh" && <><dt className="text-muted-foreground">Vulnerabilities</dt><dd>{c.cursor.vuln_error
                ? <span className="text-sev-critical">{c.cursor.vuln_error}</span>
                : c.cursor.vuln_last ? <>{c.cursor.vuln_last.findings_seen} findings · {c.cursor.vuln_last.resolved} resolved · {formatRelative(c.cursor.vuln_snapshot_at!)}{" "}<Link className="text-primary hover:underline" href="/vulnerabilities">view</Link></>
                  : "not imported yet (every 6 h after a successful sync)"}</dd></>}
            </dl>}
          </Panel>
          <Panel title="TLS trust">
            {String(c.config.url ?? "").startsWith("http://") ? (
              <p className="rounded-sm border border-sev-medium/40 bg-sev-medium/10 px-2 py-1.5 text-xs" data-testid="plain-http-warning">
                <span className="font-medium">Unencrypted HTTP.</span> The API token and imported data travel in clear text.
                Allowed only because the host resolves to a private (local network) address; switch to https:// when the source supports it.
              </p>
            ) : c.config.ca_pem ? (
              <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-xs">
                <dt className="text-muted-foreground">Mode</dt><dd>Private CA</dd>
                <dt className="text-muted-foreground">Verified name</dt><dd className="font-mono">{c.config.server_name || "URL host"}</dd>
              </dl>
            ) : c.config.pinned_sha256 ? (
              <div className="flex flex-col gap-2 text-xs">
                <p><span className="text-muted-foreground">Mode</span> · Pinned certificate (trusted on first use)</p>
                <p className="text-muted-foreground">SHA-256 fingerprint</p>
                <code className="rounded-sm border bg-muted px-2 py-1 font-mono text-[11px] break-all" data-testid="pinned-fingerprint">{c.config.pinned_sha256}</code>
                {c.config.trusted_certificate && (
                  <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1">
                    <dt className="text-muted-foreground">Subject</dt><dd className="font-mono break-all">{c.config.trusted_certificate.subject}</dd>
                    <dt className="text-muted-foreground">Names</dt><dd className="font-mono">{[...c.config.trusted_certificate.san_ip, ...c.config.trusted_certificate.san_dns].join(", ") || "—"}</dd>
                    <dt className="text-muted-foreground">Expires</dt><dd>{formatDateTime(c.config.trusted_certificate.not_after)}</dd>
                    <dt className="text-muted-foreground">Pinned</dt><dd>{formatDateTime(c.config.trusted_certificate.trusted_at)}</dd>
                  </dl>
                )}
                <p className="text-subtle">Verify once from the SIEM host or another trusted network path:<br />
                  <code className="font-mono break-all">{`openssl s_client -connect ${host.includes(":") ? host : `${host}:443`} </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256`}</code></p>
                {manage && <Button variant="outline" size="sm" className="self-start" onClick={() => setRetrust(true)}>Re-trust certificate</Button>}
              </div>
            ) : <p className="text-xs">{spec && !spec.endpoint ? "Microsoft cloud endpoints, verified by the system trust store" : "System trust store"}</p>}
            {c.detected_version && <p className="mt-2 text-[11px] text-subtle">Server version: {c.detected_version}</p>}
          </Panel>
          <Panel title="Credentials">
            <p className="text-xs text-muted-foreground">Stored encrypted. Updated {formatDateTime(c.credentials_updated_at)}. Secrets are never displayed.</p>
            {manage && credFields.length > 0 && <p className="mt-2 flex items-center gap-1.5 text-[11px] text-subtle"><KeyRound className="size-3" /> To rotate them, use Edit (locked: confirm and retype the connector name).</p>}
          </Panel>
          {can("integrations.delete") && (
            <Button variant="destructive" onClick={() => setDel(true)} className="self-start"><Trash2 className="size-4" /> Delete connector</Button>
          )}
        </div>
      </div>

      <ConfirmDialog open={retrust} onOpenChange={setRetrust} title="Re-trust certificate" confirmLabel="Pin new certificate"
        description="Use this only after the server certificate was renewed intentionally. VEXORA pins the certificate the server presents now; compare its fingerprint with the server afterwards and run a connection test."
        onConfirm={async () => {
          try { await api(`/integrations/connectors/${id}/retrust`, { method: "POST" }); refresh(); toast.success("New certificate pinned; run a connection test") }
          catch (e) { toastError(e); throw e }
        }} />
      <ConfirmDialog open={del} onOpenChange={setDel} title="Delete connector" destructive confirmLabel="Delete"
        description="Sync stops and the stored credentials are deleted. Alerts already ingested are kept as evidence."
        onConfirm={async () => {
          try { await api(`/integrations/connectors/${id}`, { method: "DELETE" }); refresh(); router.replace("/integrations/siem") }
          catch (e) { toastError(e); throw e }
        }} />
    </>
  )
}

/** The SIEM's own import threshold, in its own scale. */
function importFilter(cfg: Record<string, unknown>): string {
  if (cfg.min_rule_level != null) return Number(cfg.min_rule_level) > 0 ? `rule level ≥ ${cfg.min_rule_level}` : "all rule levels"
  if (cfg.min_magnitude != null) return Number(cfg.min_magnitude) > 1 ? `magnitude ≥ ${cfg.min_magnitude}` : "all magnitudes"
  if (cfg.min_urgency != null) return cfg.min_urgency === "informational" ? "all urgencies" : `urgency ${cfg.min_urgency} and above`
  if (cfg.min_priority != null) return Number(cfg.min_priority) > 1 ? `priority ≥ ${cfg.min_priority}` : "all priorities"
  if (cfg.min_severity != null) return ["low", "Informational"].includes(String(cfg.min_severity)) /* the lowest of that SIEM */ ? "all severities" : `severity ${cfg.min_severity} and above`
  return "default"
}
