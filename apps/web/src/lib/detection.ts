export type ActorKind = "intrusion_set" | "threat_actor" | "campaign" | "malware"

export const ACTOR_KIND_LABEL: Record<ActorKind, string> = {
  intrusion_set: "Intrusion set",
  threat_actor: "Threat actor",
  campaign: "Campaign",
  malware: "Malware",
}

export interface ActorRow {
  id: string
  kind: ActorKind
  name: string
  aliases: string[]
  first_seen: string | null
  last_seen: string | null
  confidence: number | null
  tlp: string | null
  labels: string[]
  source: string
  source_updated_at: string | null
  sighted_entities: number
  techniques: number
  indicators: number
  targets: Partial<Record<"sector" | "country" | "region", string[]>>
}

export interface ActorDetail extends Omit<ActorRow, "techniques" | "indicators" | "sighted_entities"> {
  description: string | null
  external_refs: { source: string | null; id: string | null; url: string | null }[]
  attrs: Record<string, unknown>
  indicators: number
  techniques: { id: string; name: string | null; tactics: string[]; observed_in_alerts: number }[]
  sightings: { entity: { id: string; type: string; value: string; alert_count: number; last_seen: string }; indicator: { id: string; type: string; value: string; threat: string | null } }[]
}

export interface ActorFacets {
  by_kind: Record<ActorKind, number>
  sighted: number
  targets: { kind: string; value: string; actors: number }[]
}

export type RuleStatus = "draft" | "review" | "approved" | "deprecated"

export const RULE_STATUS_VARIANT = { draft: "outline", review: "warning", approved: "success", deprecated: "planned" } as const

export interface RuleRow {
  id: string
  title: string
  status: RuleStatus
  level: string | null
  logsource: Record<string, string>
  techniques: string[]
  tactics: string[]
  valid: boolean
  version: number
  origin: "manual" | "ai" | "sigmahq" | "agentic"
  created_by: string | null
  updated_by: string | null
  reviewed_by: string | null
  reviewed_at: string | null
  created_at: string
  updated_at: string
  backtest_hits: number | null
  enabled: boolean
  self_approved: boolean
}

export interface Backtest {
  connector: string
  query: string
  notes: string[]
  window_start: string
  window_end: string
  hits: number | null
  truncated: boolean
  error: string | null
  duration_ms: number | null
  sample: { time: string | null; title: string | null; host: string | null; ref: string | null }[]
  rule_version: number
  at: string
  by: string
}

export interface RuleDetail extends RuleRow {
  content: string
  rule_uid: string | null
  validation: { ok: boolean; errors: string[]; warnings: string[] }
  review_note: string | null
  origin_alert_id: string | null
  ai_notes: { rationale: string; false_positives: string[]; limitations: string[]; provider: string; model: string; pseudonymized: boolean } | null
  last_backtest: Backtest | null
  updated_by_id: string | null
  run: { hits_total: number; last_run_at: string | null; last_status: string | null; last_error: string | null; last_hit_at: string | null } | null
  tests: Fixture[]
  test_results: FixtureResult[]
  history: { version: number; action: string; status: RuleStatus; note: string | null; by: string | null; at: string; content_changed: boolean }[]
}

export interface Fixture { name: string; expect: "match" | "no_match"; event: Record<string, unknown> }
export interface FixtureResult { name: string; expect: "match" | "no_match"; actual: "match" | "no_match" | null; passed: boolean; error: string | null }

export interface CoverageRow {
  technique: string
  name: string | null
  tactics: string[]
  actors: number
  approved_rules: number
  rule_via_parent: boolean
  pending_rules: number
  alerts: number
  status: "rule" | "observed" | "gap"
}

export interface Coverage {
  scope: "sighted" | "all" | "target"
  target: string | null
  days: number
  threat_informed: boolean
  summary: { in_scope: number; rule: number; observed: number; gap: number; actors_in_scope: number }
  techniques: CoverageRow[]
  tactics: string[]
}
