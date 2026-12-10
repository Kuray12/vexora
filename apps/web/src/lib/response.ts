export interface PlanCall {
  method?: string
  path?: string
  params?: Record<string, string>
  json?: unknown
  form?: Record<string, string>
  ssh?: string[]
}

export interface ActionPlan {
  summary: string
  calls: PlanCall[]
  resolved: Record<string, unknown>
  reversible: boolean
  native_expiry: boolean
}

export type ActionStatus = "requested" | "approved" | "rejected" | "executing" | "succeeded" | "failed" | "cancelled"

export interface ResponseAction {
  id: string
  capability: string
  capability_label: string
  disruptive: boolean
  connector_id: string | null
  connector_name: string
  vendor: string
  target_type: string
  target: string
  params: Record<string, unknown>
  plan: ActionPlan
  plan_sha256: string
  status: ActionStatus
  reason: string
  alert_id: string | null
  playbook_run_id: string | null
  requested_by: string
  requested_by_me: boolean
  reviewed_by: string | null
  reviewed_at: string | null
  review_note: string | null
  executed_by: string | null
  executed_at: string | null
  finished_at: string | null
  result: { responses?: { call: string; status: number | string; response: unknown }[]; collections?: { client_id: string; flow_id: string; artifacts: string[] }[] } | null
  error: string | null
  reverses_id: string | null
  reversed_by_id: string | null
  expires_at: string | null
  created_at: string
  can: { approve: boolean; self_approval: boolean; reject: boolean; execute: boolean; cancel: boolean; reverse: boolean }
}

export interface CapabilityInfo {
  key: string
  label: string
  description: string
  target_type: "host" | "ip" | "hash" | "edr_incident" | "user"
  disruptive: boolean
  reverse: string | null
  params: Record<string, string>
  connectors: { id: string; name: string; vendor: string; usable: boolean }[]
}

export interface PlaybookStep {
  id: string
  title: string
  kind: "enrich" | "action"
  for_each: string
  tool: string | null
  capability: string | null
  only_public: boolean
  only_malicious: boolean
  params: Record<string, unknown>
}

export interface PlaybookInfo {
  id: string
  key: string
  name: string
  description: string
  version: string
  source: "builtin" | "custom"
  definition: {
    trigger: { categories: string[]; signals_any: string[]; min_severity: string; ti_match: boolean; keywords_any?: string[] }
    steps: PlaybookStep[]
    max_targets: number
    guidance: string | null
    procedure?: { title: string; within: string | null; steps: string[] }[]
    references?: { title: string; url: string }[]
    attribution?: string | null
  }
  enabled: boolean
  enabled_at: string | null
  readiness: { step: string; capability: string; label: string; connectors: string[] }[]
  runs: number
  last_run_at: string | null
}

export interface PlaybookRunInfo {
  id: string
  playbook_id: string
  playbook_key: string
  playbook_version: string
  alert_id: string | null
  trigger: "auto" | "manual"
  started_by: string
  status: string
  summary: string | null
  created_at: string
  steps: { id: string; title: string; kind: string; items: { value?: string; connector?: string; action_id?: string; status?: string; skipped?: string; error?: string; malicious?: boolean }[] }[]
}

export const STATUS_VARIANT: Record<ActionStatus, "warning" | "info" | "critical" | "outline" | "success" | "secondary"> = {
  requested: "warning",
  approved: "info",
  rejected: "secondary",
  executing: "outline",
  succeeded: "success",
  failed: "critical",
  cancelled: "secondary",
}

export const TARGET_LABEL: Record<string, string> = {
  host: "Host name",
  ip: "IP address",
  hash: "File hash (MD5, SHA-1 or SHA-256)",
  edr_incident: "EDR incident ID",
  user: "User (UPN / login)",
}

/** Alert entity type a capability acts on. */
export const ENTITY_FOR_TARGET: Record<string, string> = { host: "host", ip: "ip", hash: "file_hash", user: "user" }
