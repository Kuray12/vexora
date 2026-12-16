export const CRITICALITIES = ["critical", "high", "medium", "low"] as const
export const ENVIRONMENTS = ["production", "staging", "development", "test", "other"] as const
export type Criticality = (typeof CRITICALITIES)[number]

export interface Asset {
  id: string
  hostname: string
  ips: string[]
  os: string | null
  criticality: Criticality | null
  environment: string | null
  owner: string | null
  business_unit: string | null
  location: string | null
  tags: string[]
  notes: string | null
  sources: Record<string, string>
  first_seen_at: string | null
  last_seen_at: string | null
  created_at: string
  updated_at: string
  alerts_30d: number
}

export interface AssetDetail extends Asset {
  alerts_by_severity_30d: Record<string, number>
  recent_alerts: { id: string; title: string; severity: string; status: string; event_time: string; asset: string | null }[]
  cases: { id: string; ref: string; title: string; status: string; severity: string; verdict: string | null; created_at: string }[]
  incidents: { id: string; ref: string; title: string; status: string; priority: string; created_at: string }[]
  responses: { id: string; capability: string; target: string; status: string; created_at: string }[]
  criticality_points: number
}

export interface AssetStats {
  total: number
  by_criticality: Record<Criticality, number>
  unrated: number
  not_seen_7d: number
}

/** "velociraptor:EDR lab" → "Velociraptor (EDR lab)". */
export function sourceLabel(key: string): string {
  const i = key.indexOf(":")
  const kind = i < 0 ? key : key.slice(0, i)
  const name = i < 0 ? "" : key.slice(i + 1)
  const base = { alerts: "Alerts", manual: "Added by hand", import: "CSV import", velociraptor: "Velociraptor" }[kind] ?? kind
  return name ? `${base} (${name})` : base
}

export const CRIT_TEXT: Record<Criticality, string> = {
  critical: "text-sev-critical",
  high: "text-sev-high",
  medium: "text-foreground",
  low: "text-muted-foreground",
}

export const CRIT_DOT: Record<Criticality, string> = {
  critical: "bg-sev-critical",
  high: "bg-sev-high",
  medium: "bg-sev-medium",
  low: "bg-muted-foreground/50",
}
