export interface SkillInput { type: "indicator" | "ip" | "host" | "user" | "string" | "integer"; label: string; required?: boolean; default?: unknown; min?: number; max?: number; help?: string }

export interface SkillReview {
  ok: boolean
  errors: string[]
  warnings: string[]
  summary: { tools?: string[]; permissions?: string[]; uses_ai?: boolean; data_leaves_vexora?: string; siem_queries?: boolean; runs_code?: boolean; steps?: number }
}

export interface InstalledSkill {
  id: string
  key: string
  name: string
  version: string
  publisher: string
  description: string
  source: "bundled" | "signed" | "custom" | "skill_md" | "community"
  agents: string[]
  instruction: boolean
  provenance: { license?: string; source_url?: string; repo?: string; commit?: string; roles?: string[]; categories?: string[] } | null
  signer_key_id: string | null
  sha256: string
  enabled: boolean
  inputs: Record<string, SkillInput>
  steps: { id: string; title: string; tool: string }[]
  tags: string[]
  review: SkillReview
  permissions: string[]
  optional_permissions: string[]
  can_run: boolean
  missing_permissions: string[]
  runs_code?: boolean
  /** tool skills: whether orchestrator agents can run it on alert entities */
  orchestrator?: { runnable: boolean; reason: string | null; skipped_optional_tools: string[] } | null
  installed_at: string
  updated_at: string
  manifest?: Record<string, unknown>
}

export interface SkillRunStep { id: string; title: string; tool: string; status: "ok" | "failed" | "skipped"; reason?: string; error?: string; output?: Record<string, unknown>; duration_ms?: number }

export interface SkillRun {
  id: string
  skill_id: string | null
  skill_key: string
  skill_name: string
  version: string
  /** null when the run's data is hidden from this reader (see `redacted`). */
  inputs: Record<string, unknown> | null
  /** true when the reader is not the owner and lacks a permission of a tool the run used. */
  redacted?: boolean
  status: "succeeded" | "failed" | "partial"
  error: string | null
  duration_ms: number | null
  origin_alert_id: string | null
  triggered_by?: "user" | "orchestrator"
  orchestration_run_id?: string | null
  orchestration_step_seq?: number | null
  started_at: string
  steps?: SkillRunStep[]
  output?: Record<string, unknown> | null
}

export interface CatalogItem {
  key: string
  name: string
  version: string
  publisher: string
  description: string
  tags: string[]
  source: "bundled" | "community"
  roles?: string[]
  agents?: string[]
  license?: string
  url?: string
  review: SkillReview
  sha256: string
  state: "available" | "installed" | "update"
  installed_version: string | null
  category?: string | null
  default?: boolean
  copilot_agents?: string[]
  skill_id?: string | null
  enabled?: boolean
}

export const SOURCE_LABEL = { bundled: "VEXORA", signed: "Signed partner", custom: "Custom", skill_md: "SKILL.md import", community: "Community (curated)" } as const

/** entity types from an alert that can feed a skill input type */
export const INPUT_ENTITY_TYPES: Record<SkillInput["type"], string[]> = {
  indicator: ["ip", "domain", "url", "file_hash", "host", "user"],
  ip: ["ip"],
  host: ["host"],
  user: ["user"],
  string: ["ip", "domain", "url", "file_hash", "host", "user"],
  integer: [],
}

export interface RegistryPackage {
  key: string
  version: string
  title: string
  description: string | null
  publisher: string | null
  publisher_key_id: string
  download_url: string
  sha256: string
  trusted: boolean
  trusted_publisher: string | null
  installed_version: string | null
  /** key that signed the installed version; updates must come from the same key */
  installed_signer_key_id?: string | null
  state: "available" | "update" | "installed" | "conflict"
  can_install: boolean
  reason: string | null
}

export interface RegistryListing { configured: boolean; url: string | null; name?: string | null; packages: RegistryPackage[] }

export interface SandboxStatus { configured: boolean; available: boolean; reason: string | null; last_heartbeat_age_s?: number; runner?: { version?: string; rlimits?: boolean; python?: string } }
