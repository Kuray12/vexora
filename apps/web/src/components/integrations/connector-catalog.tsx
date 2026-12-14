"use client"

import { useQuery } from "@tanstack/react-query"
import Link from "next/link"
import { CheckCircle2, Plus, Settings2 } from "lucide-react"
import { useState } from "react"

import { EditConnectorButton } from "@/components/integrations/connector-edit"
import { ConnectMethodDialog } from "@/components/integrations/connect-method-dialog"
import { ConnectorFormDialog } from "@/components/integrations/connector-form-dialog"
import { useVendors } from "@/components/integrations/vendor-fields"
import { VendorLogo } from "@/components/integrations/vendor-logo"
import { PageHeader } from "@/components/layout/page-header"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { ErrorState, LoadingState } from "@/components/ui/states"
import { api } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import { formatDateTime, formatRelative } from "@/lib/format"
import { endpointSummary, groupConnectionOptions, ACTION_KINDS, type Connector, type ConnectorKind, type VendorSpec } from "@/lib/integrations"
import { cn } from "@/lib/utils"

const CAP_LABEL: Record<string, string> = {
  "edr.contain_host": "contain host", "edr.release_host": "release host", "edr.block_hash": "block hash",
  "edr.unblock_hash": "unblock hash", "edr.isolate_incident_workload": "isolate incident workload",
  "network.block_ip": "block IP", "network.unblock_ip": "unblock IP",
  "identity.disable_user": "disable user", "identity.enable_user": "re-enable user",
  "identity.revoke_sessions": "revoke sessions",
  "forensics.collect_triage": "triage collection", "forensics.yara_scan": "YARA scan",
  "forensics.collect_artifacts": "collect artifacts",
}

const COPY = {
  siem: {
    title: "SIEM Connectors",
    description: "Read-only connections to the organisation's SIEM. VEXORA does not replace the SIEM; it reads alerts, normalises them and hands them to the orchestrator.",
    catalog: "Available SIEM integrations",
    catalogHint: "Choose a SIEM and fill in a few fields. Every connector stays disabled until a real connection test passes.",
    empty: "Connect one of the SIEMs above to start receiving alerts.",
  },
  threat_intel: {
    title: "Threat Intelligence Sources",
    description: "Indicator feeds and vulnerability intelligence. Imported indicators are matched against entities from your alerts. Feeds send nothing from your alerts; reputation lookups (VirusTotal, AbuseIPDB checks) send only the values they look up.",
    catalog: "Available sources",
    catalogHint: "Choose a source and enter the key it needs. Each source stays disabled until a real connection test passes.",
    empty: "Connect a source above to start importing intelligence.",
  },
  edr: {
    title: "EDR / XDR",
    description: "Endpoint platforms VEXORA can ask to contain hosts or block file hashes. They are only used for response actions that a second person has approved; VEXORA imports nothing from them.",
    catalog: "Available endpoint integrations",
    catalogHint: "Choose your EDR and enter its API credentials. A connector can be enabled for response actions once a real connection test passes.",
    empty: "Connect an EDR above to make containment actions available to playbooks and analysts.",
  },
  network: {
    title: "Network Security",
    description: "Firewalls VEXORA can ask to block or unblock IP addresses. Only approved response actions use them, and addresses in each connector's 'never block' ranges are always refused.",
    catalog: "Available firewall integrations",
    catalogHint: "Choose your firewall and enter its API access. A connector can be enabled for response actions once a real connection test passes.",
    empty: "Connect a firewall above to make blocking actions available to playbooks and analysts.",
  },
  identity: {
    title: "Identity",
    description: "Identity providers VEXORA can ask to disable an account or sign a user out everywhere (revoke sessions and refresh tokens), for example after credential theft. Only approved response actions use them, and protected accounts (break-glass, admins) are always refused.",
    catalog: "Available identity integrations",
    catalogHint: "Choose your identity provider and enter an app registration or API token with user-management rights. It can be enabled for response actions once a real connection test passes.",
    empty: "Connect an identity provider above to make account containment available to playbooks and analysts.",
  },
  forensics: {
    title: "Forensics",
    description: "Digital forensics platforms VEXORA can ask to collect a triage package, scan processes with YARA or collect read-only artifacts from an endpoint. Every collection is an approved response action; VEXORA never opens a live shell on an endpoint.",
    catalog: "Available forensics integrations",
    catalogHint: "Paste the API client config created on your forensics server (role: investigator). It can be enabled for collections once a real connection test passes.",
    empty: "Connect a forensics server above to make triage collection and YARA scans available.",
  },
  storage: {
    title: "Storage Providers",
    description: "S3-compatible object storage for incident evidence and generated reports. VEXORA encrypts every object (AES-256-GCM) before upload, so the provider only holds ciphertext, and checks each object's SHA-256 when it is read. Without a provider, objects are kept in the database.",
    catalog: "Available providers",
    catalogHint: "Choose a provider, enter the bucket and a bucket-scoped access key. One provider is active at a time; it becomes active once its read/write test passes and you enable it.",
    empty: "No provider configured: evidence and reports are stored in the PostgreSQL database.",
  },
} as const

type Status = { label: string; variant: "success" | "warning" | "critical" | "info"; bar: string }

function statusOf(c: Connector): Status {
  if (!c.validated) return { label: "Needs test", variant: "warning", bar: "bg-sev-medium" }
  if (c.enabled && c.health === "error") return { label: "Error", variant: "critical", bar: "bg-sev-critical" }
  if (c.enabled && c.health === "degraded") return { label: "Degraded", variant: "warning", bar: "bg-sev-medium" }
  if (c.enabled) return { label: "Connected", variant: "success", bar: "bg-emerald-500" }
  return { label: "Paused", variant: "info", bar: "bg-muted-foreground/40" }
}

function Metric({ c, kind }: { c: Connector; kind: ConnectorKind }) {
  if (kind === "storage") return <>{c.enabled ? "active store" : "inactive"}</>
  if (ACTION_KINDS.includes(kind)) return <>{c.config.ingest_alerts === "on" || c.config.ingest_alerts === "syslog" ? `${c.alerts_total} alerts${c.config.ingest_alerts === "syslog" ? " (syslog)" : ""}` : c.enabled ? "ready for response actions" : "not available for actions"}</>
  return <>{kind === "siem" ? `${c.alerts_total.toLocaleString()} alerts` : `${c.indicators_total.toLocaleString()} records`}</>
}

/** One connected instance inside its vendor card. */
function Instance({ c, kind, spec, manage }: { c: Connector; kind: ConnectorKind; spec: VendorSpec; manage: boolean }) {
  const st = statusOf(c)
  return (
    <div className="rounded-md border bg-background/60 px-3 py-2.5" data-testid={`connected-${c.id}`}>
      <div className="flex items-center gap-2">
        <span className="min-w-0 flex-1 truncate text-[13px] font-medium" title={endpointSummary(c) || undefined}>{c.name}</span>
        <Badge variant={st.variant}>{st.label === "Connected" && <CheckCircle2 className="size-3" />}{st.label}</Badge>
      </div>
      <p className="mt-0.5 flex flex-wrap gap-x-2 text-[11px] text-muted-foreground">
        <span><Metric c={c} kind={kind} /></span><span className="text-subtle">·</span>
        <span title={formatDateTime(c.last_success_at)}>{c.last_success_at ? `synced ${formatRelative(c.last_success_at)}` : "never synced"}</span>
      </p>
      {c.last_error && c.health !== "healthy" && <p className="mt-1 truncate text-[11px] text-sev-critical" title={c.last_error}>{c.last_error}</p>}
      <div className="mt-2 flex gap-1.5">
        <Button size="sm" variant="outline" className="h-7 text-xs" asChild><Link href={`/integrations/siem/${c.id}`}><Settings2 className="size-3.5" /> Manage</Link></Button>
        {manage && <EditConnectorButton c={c} spec={spec} />}
      </div>
    </div>
  )
}

export function ConnectorCatalog({ kind }: { kind: ConnectorKind }) {
  const { can } = useAuth()
  const copy = COPY[kind]
  const [vendor, setVendor] = useState<VendorSpec | null>(null)
  const [choose, setChoose] = useState<VendorSpec[] | null>(null)
  // one card per vendor; several products of a vendor are connection options of that card
  const connect = (specs: VendorSpec[]) => (specs.length > 1 ? setChoose(specs) : setVendor(specs[0]))
  const q = useQuery({
    queryKey: ["connectors", kind],
    queryFn: () => api<Connector[]>("/integrations/connectors", { query: { kind } }),
    refetchInterval: 15_000,
  })
  const vendors = useVendors(kind)
  const mine = (v: VendorSpec) => (q.data ?? []).filter((c) => c.vendor === v.vendor && c.product === v.product)
  const groups = new Map<string, VendorSpec[]>()
  for (const v of vendors.data ?? []) groups.set(v.category || "", [...(groups.get(v.category || "") ?? []), v])
  const connected = (q.data ?? []).length
  const healthy = (q.data ?? []).filter((c) => statusOf(c).label === "Connected").length
  const issues = (q.data ?? []).filter((c) => ["Error", "Degraded", "Needs test"].includes(statusOf(c).label)).length

  return (
    <>
      <PageHeader title={copy.title} description={copy.description}
        meta={q.data && <span className="inline-flex flex-wrap gap-1.5" data-testid="catalog-summary">
          <Badge variant="outline">{connected} connected</Badge>
          {healthy > 0 && <Badge variant="success">{healthy} healthy</Badge>}
          {issues > 0 && <Badge variant="warning">{issues} need attention</Badge>}
        </span>} />
      <p className="-mt-2 mb-4 text-xs text-muted-foreground">{copy.catalogHint}</p>
      {vendors.isPending || q.isPending ? <LoadingState /> : vendors.isError ? <ErrorState error={vendors.error} onRetry={() => void vendors.refetch()} /> : (
        <div className="flex flex-col gap-6" data-testid="vendor-list">
          {[...groups.entries()].map(([category, list]) => (
            <section key={category}>
              {category && <h3 className="mb-2 text-xs font-medium tracking-wide text-subtle uppercase">{category}</h3>}
              <ul className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
                {groupConnectionOptions(list).sort((a, b) => Number(a.flatMap(mine).length === 0) - Number(b.flatMap(mine).length === 0)).map((specs) => {
                  const v = specs[0]
                  const inst = specs.flatMap(mine)
                  const st = inst.length ? statusOf(inst[0]) : null
                  return (
                    <li key={`${v.vendor}/${v.product}`} data-testid={`vendor-${v.vendor === "abusech" ? v.product : v.vendor}`}
                      className={cn("relative flex flex-col gap-2.5 overflow-hidden rounded-xl border bg-card p-4 shadow-xs", inst.length > 0 && "border-border-strong")}>
                      {st && <span className={cn("absolute inset-x-0 top-0 h-0.5", st.bar)} aria-hidden />}
                      <div className="flex items-start gap-3">
                        <VendorLogo vendor={v.vendor} size={36} />
                        <div className="min-w-0 flex-1">
                          <p className="font-medium">{v.label}</p>
                          {inst.length === 0 && <p className="text-xs text-muted-foreground">{v.description}</p>}
                        </div>
                      </div>
                      {inst.length === 0 ? (
                        <>
                          {v.capabilities.length > 0 && <p className="flex flex-wrap gap-1">{v.capabilities.map((c) => <Badge key={c} variant="secondary">{CAP_LABEL[c] ?? c}</Badge>)}{v.ingests_alerts && <Badge variant="info">imports alerts (optional)</Badge>}</p>}
                          {specs.length > 1 && <p className="text-[11px] text-muted-foreground" data-testid="connect-options">{specs.length} ways to connect: {specs.map((s) => s.method).join(" · ")}</p>}
                          <p className="text-[11px] text-subtle" title={v.validation}>Adapter status: {v.validation}</p>
                          <div className="mt-auto flex items-center justify-between gap-2 pt-1">
                            <span className="text-[11px] text-muted-foreground">Not connected</span>
                            {can("integrations.create") && <Button size="sm" variant="outline" onClick={() => connect(specs)}><Plus className="size-3.5" /> Connect</Button>}
                          </div>
                        </>
                      ) : (
                        <>
                          <div className="flex flex-col gap-2">{inst.map((c) => <Instance key={c.id} c={c} kind={kind} spec={specs.find((s) => s.product === c.product) ?? v} manage={can("integrations.update")} />)}</div>
                          {can("integrations.create") && <button type="button" onClick={() => connect(specs)} className="mt-auto self-start text-[11px] text-muted-foreground hover:text-foreground hover:underline"><Plus className="mr-0.5 inline size-3" />Add another {v.label} instance</button>}
                        </>
                      )}
                    </li>
                  )
                })}
              </ul>
            </section>
          ))}
          {connected === 0 && <p className="text-xs text-muted-foreground">{copy.empty}</p>}
        </div>
      )}
      {choose && (
        <ConnectMethodDialog specs={choose} onOpenChange={(o) => !o && setChoose(null)} onPick={(s) => { setChoose(null); setVendor(s) }} />
      )}
      {vendor && can("integrations.create") && (
        <ConnectorFormDialog key={`${vendor.vendor}/${vendor.product}`} vendor={vendor} open onOpenChange={(o) => !o && setVendor(null)} />
      )}
    </>
  )
}
