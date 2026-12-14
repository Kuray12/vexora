export const ENTITY_TYPES = ["host", "user", "ip", "domain", "url", "process", "file_hash"] as const

export interface GraphNode {
  id: string
  kind: "alert" | (typeof ENTITY_TYPES)[number]
  ref: string
  label: string
  seed: boolean
  // alert nodes
  severity?: string
  status?: string
  time?: string
  rule_id?: string | null
  mitre_techniques?: string[]
  mitre_tactics?: string[]
  // entity nodes
  alert_count?: number
  first_seen?: string
  last_seen?: string
}

export interface GraphEdge {
  source: string
  target: string
  kind: "observed" | "correlated" | "temporal"
  evidence: string[]
  weight?: number
  via?: string
  gap_seconds?: number
}

export interface TacticSequence {
  steps: { tactic: string; first_seen: string; alert_ids: string[] }[]
  follows_kill_chain_order: boolean
  note: string
}

export interface GraphData {
  seed: { kind: string; label: string }
  window: { start: string | null; end: string | null }
  nodes: GraphNode[]
  edges: GraphEdge[]
  tactic_sequence: TacticSequence
  truncated: boolean
  counts: { alerts: number; entities: number; edges: number }
}

export type TimelineItem =
  | { kind: "alert"; id: string; time: string; time_raw: string | null; source_timezone: string | null; source: string; source_ref: string
      severity: string; source_severity: string; title: string; rule_id: string | null; status: string; asset: string | null
      entities: { type: string; value: string }[]; mitre_techniques: string[]; seed: boolean }
  | { kind: "analyst"; id: string; time: string; action: string; body: string; author_id: string | null }

export interface TimelineData {
  seed: { kind: string; label: string }
  window: { start: string | null; end: string | null }
  items: TimelineItem[]
  truncated: boolean
}

export interface EntityHit {
  id: string
  type: string
  value: string
  alert_count: number
  first_seen: string
  last_seen: string
}

export interface Seed { investigation?: string; alert?: string; entity?: string }

export function seedQuery(seed: Seed, hours: number): Record<string, string> {
  const q: Record<string, string> = { hours: String(hours) }
  if (seed.investigation) q.investigation_id = seed.investigation
  else if (seed.alert) q.alert_id = seed.alert
  else if (seed.entity) q.entity_id = seed.entity
  return q
}

export function hasSeed(s: Seed): boolean {
  return Boolean(s.investigation || s.alert || s.entity)
}
