export interface ConnectorCheck {
  key: string
  label: string
  ok: boolean
  detail: string
}

export interface ConnectorTestResult {
  ok: boolean
  version: string | null
  checks: ConnectorCheck[]
}

export interface Connector {
  id: string
  name: string
  kind: string
  vendor: string
  product: string
  enabled: boolean
  /** Vendor-specific; endpoint vendors have url/TLS fields, Sentinel has tenant/workspace ids. */
  config: {
    url?: string
    index_pattern?: string
    index?: string
    time_field?: string
    tenant_id?: string
    client_id?: string
    workspace_id?: string
    ca_pem?: string | null
    ca_pem_configured?: boolean
    server_name?: string | null
    pinned_sha256?: string | null
    initial_lookback_hours: number
    orchestrate_min_severity: string
    max_runs_per_sync: number
    ingest_alerts?: "on" | "off" | "syslog"
    syslog_sources?: string | null
    response_mode?: "feed" | "none"
    ingest_min_severity?: string
    trusted_certificate?: {
      sha256: string; subject: string; issuer: string; san_ip: string[]; san_dns: string[]
      not_after: string; trusted_at: string; method: string
    } | null
  }
  credentials_configured: boolean
  credentials_updated_at: string | null
  sync_interval_seconds: number
  health: "unknown" | "healthy" | "degraded" | "error"
  consecutive_failures: number
  last_test_at: string | null
  last_test_result: ConnectorTestResult | null
  last_sync_at: string | null
  last_success_at: string | null
  next_sync_at: string | null
  last_error: string | null
  detected_version: string | null
  cursor: { max_ms?: number; since?: string; vuln_snapshot_at?: string; vuln_error?: string | null; vuln_last?: { findings_seen: number; resolved: number; complete: boolean } }
  alerts_total: number
  indicators_total: number
  validated: boolean
  created_at: string
}

export interface SyncJob {
  id: string
  started_at: string
  finished_at: string | null
  status: "running" | "succeeded" | "failed"
  trigger: string
  fetched: number
  inserted: number
  duplicates: number
  runs_created: number
  pages: number
  error: string | null
}

export interface CertificateInfo {
  sha256: string
  subject: string
  issuer: string
  san_dns: string[]
  san_ip: string[]
  not_before: string
  not_after: string
  self_signed: boolean
}

export interface AlertItem {
  id: string
  connector_id: string | null
  connector_name: string | null
  source_vendor: string
  source_product: string
  source_event_id: string
  source_ref: string
  source_alert_id: string | null
  event_time: string
  event_time_raw: string | null
  ingested_at: string
  severity: "critical" | "high" | "medium" | "low" | "informational"
  source_severity: string
  source_level: number | null
  title: string
  rule_id: string | null
  rule_groups: string[]
  category: string
  signals: string[]
  mitre_techniques: string[]
  mitre_tactics: string[]
  entities: { type: string; value: string }[]
  asset: string | null
  status: "new" | "investigating" | "triaged" | "resolved" | "false_positive"
  status_updated_at: string | null
  status_reason: string | null
  triage: { assessment: string | null; ai_used: boolean; verdict: string | null; confidence: string | null; summary: string | null } | null
  orchestration_run_id: string | null
  orchestration_status: string | null
  orchestration_note: string | null
  triage_method?: string | null
  prescore?: number | null
  prescore_reasons?: string[] | null
}

export interface AlertDetail extends AlertItem {
  raw: Record<string, unknown>
  raw_truncated: boolean
}

export interface VendorField {
  key: string
  label: string
  type: "url" | "text" | "password" | "textarea" | "number" | "select"
  target: "config" | "credentials" | "connector"
  required: boolean
  advanced: boolean
  placeholder: string | null
  help: string | null
  default: string | number | null
  options: string[] | null
  option_labels?: Record<string, string> | null
}

export interface VendorSpec {
  vendor: string
  product: string
  label: string
  description: string
  endpoint: boolean
  fields: VendorField[]
  setup: string[]
  validation: string
  kind: ConnectorKind
  category: string
  capabilities: string[]
  ingests_alerts: boolean
  /** Connection option of the vendor (e.g. "REST API", "Syslog + blocklist feed") and its trade-offs. */
  method: string
  method_note: string
}

/** Blocklist feed of a syslog-connected firewall (GET /integrations/connectors/{id}/feed). */
export interface FeedInfo {
  enabled: boolean
  url: string
  username: string
  has_token: boolean
  token_created_at: string | null
  last_pull_at: string | null
  last_pull_ip: string | null
  pulls: number
  entries: { value: string; added_at: string }[]
}

/** Answer of POST /integrations/connectors/{id}/feed-token; the token is shown once. */
export interface FeedCredentials {
  url: string
  username: string
  token: string
}

/**
 * One catalogue card per product, except that the products of a vendor that declare a
 * connection method (e.g. "REST API" and "Syslog + blocklist feed") share one card whose
 * Connect button offers them as options. Order is preserved.
 */
export function groupConnectionOptions(specs: VendorSpec[]): VendorSpec[][] {
  const groups = new Map<string, VendorSpec[]>()
  for (const spec of specs) {
    const key = spec.method ? spec.vendor : `${spec.vendor}/${spec.product}`
    groups.set(key, [...(groups.get(key) ?? []), spec])
  }
  return [...groups.values()]
}

export type ConnectorKind = "siem" | "threat_intel" | "edr" | "network" | "identity" | "forensics" | "storage"
export const ACTION_KINDS: ConnectorKind[] = ["edr", "network", "identity", "forensics"]
export const KIND_PAGE: Record<ConnectorKind, { href: string; label: string }> = {
  siem: { href: "/integrations/siem", label: "SIEM Connectors" },
  threat_intel: { href: "/integrations/threat-intel", label: "Threat Intelligence Sources" },
  edr: { href: "/integrations/edr", label: "EDR / XDR" },
  network: { href: "/integrations/network", label: "Network Security" },
  identity: { href: "/integrations/identity", label: "Identity" },
  forensics: { href: "/integrations/forensics", label: "Forensics" },
  storage: { href: "/integrations/storage", label: "Storage Providers" },
}

/** One-line description of where a connector reads from. */
export function endpointSummary(c: Connector): string {
  const cfg = c.config
  if (cfg.workspace_id) return `workspace ${cfg.workspace_id}`
  const where = cfg.index_pattern ?? (cfg.index ? `index=${cfg.index}` : null)
  return [cfg.url, where].filter(Boolean).join(" · ")
}

export function vendorLabel(vendors: VendorSpec[] | undefined, c: Pick<Connector, "vendor" | "product">): string {
  return vendors?.find((v) => v.vendor === c.vendor && v.product === c.product)?.label ?? `${c.vendor}/${c.product}`
}

export const SEVERITY_ORDER =["critical", "high", "medium", "low", "informational"] as const

export interface AlertContext {
  threat_intel: import("@/lib/intel").TIMatch[] | null
  ip_reputation: import("@/lib/intel").IpReputation[] | null
  virustotal: import("@/lib/intel").VirusTotalReport[] | null
  detections: { rule_kind: "library" | "custom" | "analytic"; rule_id: string; title: string; author: string | null; level: string | null; created_alert: boolean; url: string | null; guidance: string[] | null; details: Record<string, unknown> | null; at: string }[]
  entities: { type: string; value: string }[]
  triage: {
    assessment: string | null; ai_used: boolean; verdict: string | null; confidence: string | null; summary: string | null
    recommended_next_steps: string[]; missing_evidence: string[]; limitations: string[]; false_positive_considerations: string[]
  } | null
  investigation: { assessment: string | null; summary: string | null; ai_used: boolean; recommended_next_steps: string[] } | null
  related: { id: string; title: string; severity: string; status: string; event_time: string; shared_entities: { type: string; value: string }[] }[]
}

export interface AlertStats {
  hours: number
  total: number
  unresolved: number
  orchestrated: number
  by_severity: Record<string, number>
  by_status: Record<string, number>
}