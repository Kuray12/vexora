export interface IndicatorItem {
  id: string
  type: "ip" | "domain" | "url" | "file_hash" | "email"
  value: string
  threat: string | null
  tags: string[]
  confidence: number | null
  tlp: string | null
  description: string | null
  source_ref: string | null
  first_seen: string | null
  last_seen: string | null
  expires_at: string | null
  source: string | null
  connector_id: string
}

export interface Sighting {
  entity: { id: string; type: string; value: string; alert_count: number; first_seen: string; last_seen: string }
  indicator: IndicatorItem
}

export interface TIMatch {
  indicator: { id: string; type: string; value: string; threat: string | null; tags: string[]; confidence: number | null; tlp: string | null; source_ref: string | null; last_seen: string | null }
  source: { name: string; product: string }
  entity_values?: string[]
  attributed_to?: { id: string; name: string; kind: string }[]
}

export interface CveRow {
  cve: string
  severity: string
  cvss: number | null
  assets: number
  findings: number
  packages: string[]
  first_seen: string
  published_at: string | null
  description: string | null
  priority: "urgent" | "high" | "medium" | "low"
  kev: boolean
  kev_date_added: string | null
  kev_due_date: string | null
  kev_ransomware: string | null
  kev_required_action: string | null
  epss: number | null
  epss_percentile: number | null
  nvd: { found: boolean; cvss_score: number | null; cvss_version: string | null; cvss_vector: string | null; severity: string | null;
    cwe: string[]; status: string | null; published: string | null; last_modified: string | null; references: string[]; fetched_at: string } | null
}

export interface VulnStats {
  active_findings: number
  by_severity: Record<string, number>
  assets: number
  cves: number
  kev_cves: number
  by_priority: Record<string, number>
  sources: { id: string; name: string; last_snapshot_at: string | null; last: { findings_seen: number; resolved: number; complete: boolean } | null; error: string | null }[]
  enrichment: { kev: string | null; epss: string | null; nvd: string | null; kev_enabled: boolean; epss_enabled: boolean; nvd_enabled: boolean }
}

export interface HuntConnector { id: string; name: string; vendor: string; language: "lucene" | "kql" | "spl" | "aql" | null; hint: string | null; supported: boolean; validated: boolean; default_index: string | null }

export interface HuntRow { time: string | null; ref: string | null; title: string | null; host: string | null; rule_id?: string; level?: number; summary?: string | null; doc: Record<string, unknown> }

export interface HuntRun {
  id: string
  connector_name: string
  language: string
  query: string
  index: string | null
  window_start: string
  window_end: string
  status: "succeeded" | "failed"
  result_count: number
  truncated: boolean
  duration_ms: number | null
  error: string | null
  created_at: string
  rows?: HuntRow[]
}

export interface IpReputation {
  ip: string
  source: string
  score: number | null
  total_reports: number | null
  country: string | null
  isp: string | null
  usage_type: string | null
  whitelisted: boolean | null
  last_reported_at: string | null
  checked_at: string
}

/** Stored VirusTotal lookup of an alert observable (engine counts from its last analysis). */
export interface VirusTotalReport {
  type: "ip" | "domain" | "url" | "file_hash"
  value: string
  source: string
  found: boolean
  malicious: number | null
  suspicious: number | null
  harmless: number | null
  undetected: number | null
  reputation: number | null
  label: string | null
  tags: string[]
  country: string | null
  owner: string | null
  last_analysis_at: string | null
  checked_at: string
  url: string
}

export type VirusTotalVerdict = "malicious" | "suspicious" | "clean" | "unknown"

/** Plain reading of the engine counts: any malicious engine is flagged, none at all is unknown. */
export function virusTotalVerdict(r: Pick<VirusTotalReport, "found" | "malicious" | "suspicious">): VirusTotalVerdict {
  if (!r.found) return "unknown"
  if ((r.malicious ?? 0) > 0) return "malicious"
  if ((r.suspicious ?? 0) > 0) return "suspicious"
  return "clean"
}

export const PRIORITY_VARIANT = { urgent: "critical", high: "high", medium: "warning", low: "info" } as const
