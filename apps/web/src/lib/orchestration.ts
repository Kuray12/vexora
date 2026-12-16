// Types mirroring apps/api/vexora/orchestration/router.py

export type RunStatus = "running" | "paused" | "completed" | "blocked" | "failed" | "cancelled" | "rejected"
export type StepStatus =
  | "pending" | "queued" | "running" | "succeeded" | "failed" | "blocked" | "skipped" | "cancelled"

export interface RunSummary {
  id: string
  trigger_type: "manual" | "event" | "schedule"
  title: string
  source: string
  event_class: string
  priority: "P1" | "P2" | "P3" | "P4"
  priority_score: number
  status: RunStatus
  status_reason: string | null
  escalated: boolean
  steps_total: number
  steps_done: number
  agents: string[]
  created_at: string
  finished_at: string | null
  /** true when the caller lacks the trigger's source-data permission (e.g. alerts.read) */
  trigger_redacted?: boolean
}

export interface RunStep {
  seq: number
  agent_key: string
  agent_name: string
  task_type: string
  rationale: string
  depends_on: number[]
  conditions: string[]
  require_success: boolean
  status: StepStatus
  status_reason: string | null
  attempts: number
  max_attempts: number
  timeout_seconds: number
  output: Record<string, unknown> | null
  /** true when the output exists but needs a permission the caller lacks */
  output_redacted?: boolean
  started_at: string | null
  finished_at: string | null
}

export interface OrchestrationEvent {
  id: string
  run_id: string
  step_seq: number | null
  occurred_at: string
  kind: string
  message: string
  data: Record<string, unknown>
}

export interface RunDetail extends RunSummary {
  trigger: Record<string, unknown>
  classification: { reasons: string[]; score_kind: string; escalation_reason: string | null }
  escalation_reason: string | null
  summary: { missing_dependencies?: string[]; steps?: Record<string, number> }
  steps: RunStep[]
  events: OrchestrationEvent[]
}

export interface DependencyStatus {
  key: string
  label: string
  how_to_enable: string
  available: boolean
}

export interface OrchestratorStatus {
  generated_at: string
  operational: boolean
  workers: {
    worker_id: string
    hostname: string
    version: string
    concurrency: number
    active_steps: number
    started_at: string
    last_seen_at: string
    online: boolean
  }[]
  active_steps: { pending: number; queued: number; running: number }
  runs_total: Record<string, number>
  runs_last_24h: Record<string, number>
  escalations_last_7d: number
  enabled_schedules: number
  dependencies: DependencyStatus[]
}

export interface PreviewResult {
  classification: { event_class: string; priority: string; score: number; score_kind: string; reasons: string[]; escalate: boolean; escalation_reason: string | null }
  rejected_reason: string | null
  steps: {
    seq: number
    agent_key: string
    agent_name: string
    task_type: string
    rationale: string
    depends_on: number[]
    conditions: string[]
    missing_dependencies: string[]
    agent_enabled: boolean
  }[]
}

export interface Agent {
  key: string
  name: string
  version: string
  description: string
  spec: {
    responsibilities: string[]
    task_types: string[]
    skills: string[]
    tools: string[]
    requires: string[]
    max_autonomy_tier: number
    deterministic_mode: string | null
    output_contract: string[]
    note?: string
  }
  enabled: boolean
  timeout_seconds: number
  max_attempts: number
  missing_dependencies: { key: string; label: string; how_to_enable: string }[]
  ready: boolean
  stats: {
    window_days: number
    by_status: Record<string, number>
    executions: number
    success_rate: number | null
    avg_duration_seconds: number | null
    last_finished_at: string | null
    active_tasks: number
  }
  updated_at: string
}

export interface Schedule {
  id: string
  name: string
  operation: string
  agent_key: string
  cron: string
  timezone: string
  enabled: boolean
  next_run_at: string | null
  last_run_at: string | null
  last_status: string | null
  created_at: string
}

export interface ScheduleExecution {
  id: string
  scheduled_for: string
  triggered_at: string
  status: "triggered" | "skipped_overlap"
  reason: string | null
  manual: boolean
  run_id: string | null
  run_status: RunStatus | null
}

export const SIGNALS = [
  "brute_force", "password_spray", "successful_login_after_failures", "privileged_account",
  "encoded_powershell", "script_execution", "suspicious_parent_process", "malware_detected",
  "hash_match", "lateral_movement", "remote_service_creation", "credential_access", "outbound_c2",
  "data_exfiltration", "new_ioc", "cve_published", "known_exploited", "rule_noisy", "rule_failing",
] as const

export const OPERATIONS: { value: string; label: string }[] = [
  { value: "threat_hunt", label: "Threat hunt" },
  { value: "detection_health", label: "Detection rule health check" },
  { value: "intel_update", label: "Threat intelligence refresh" },
  { value: "vulnerability_correlation", label: "Vulnerability correlation" },
  { value: "incident_reassessment", label: "Open incident reassessment" },
  { value: "posture_report", label: "SOC operations report" },
]

export function humanize(s: string): string {
  return s.replace(/[_:]/g, " ").replace(/^\w/, (c) => c.toUpperCase())
}
