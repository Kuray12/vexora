import type { SlaSettings } from "./sla"

// Mirrors the backend response models (apps/api/vexora/**/schemas & routers).

export interface RoleSummary {
  id: string
  key: string
  name: string
  is_system: boolean
  is_active: boolean
}

export interface User {
  id: string
  email: string
  username: string
  full_name: string
  auth_source: string
  is_active: boolean
  must_change_password: boolean
  mfa_enabled: boolean
  locked_until: string | null
  is_locked: boolean
  last_login_at: string | null
  created_at: string
  roles: RoleSummary[]
}

export type Restriction = "password_change_required" | "mfa_enrollment_required"

export interface Me {
  user: User
  permissions: string[]
  restrictions: Restriction[]
  session: { id: string; expires_at: string; remember_me: boolean }
  organization_name: string
}

export interface Page<T> {
  items: T[]
  total: number
  page: number
  page_size: number
}

export interface Role {
  id: string
  key: string
  name: string
  description: string
  is_system: boolean
  is_active: boolean
  user_count: number
  permissions: string[]
  created_at: string
  updated_at: string
}

export interface Permission {
  code: string
  category: string
  description: string
  enforced_from_phase: number
  privileged: boolean
}

export interface AuditEntry {
  id: string
  occurred_at: string
  category: string
  action: string
  outcome: "success" | "failure" | "denied"
  actor_user_id: string | null
  actor_label: string | null
  actor_ip: string | null
  user_agent: string | null
  request_id: string | null
  resource_type: string | null
  resource_id: string | null
  details: Record<string, unknown>
}

export interface SessionEntry {
  id: string
  created_at: string
  last_seen_at: string
  expires_at: string
  ip_address: string | null
  user_agent: string | null
  current: boolean
}

export interface SecuritySettings {
  session_idle_minutes: number
  session_absolute_hours: number
  remember_me_days: number
  lockout_threshold: number
  lockout_minutes: number
  password_min_length: number
  mfa_required: boolean
  self_service_password_reset: boolean
}

export interface PlatformSettings {
  organization: { name: string }
  security: SecuritySettings
  retention: RetentionSettings
  sla: SlaSettings
}

export interface RetentionSettings {
  audit_days: number
  closed_alert_days: number
  copilot_days: number
  hunt_run_days: number
  case_days: number
  incident_days: number
  response_action_days: number
  operational_days: number
  archive_to_storage: boolean
  archive_days: number
}

export interface ChainVerification {
  ok: boolean
  entries: number
  first_seq: number | null
  last_seq: number | null
  head_hash: string | null
  head_at: string | null
  starts_from: string
  problems: string[]
  verified_at: string
}

export interface Capability {
  key: string
  label: string
  available: boolean
  reason: string | null
  available_in_phase: number | null
}

export interface DashboardRange { start: string; end: string; label: string; bucket: "hour" | "day"; hours: number }

export interface DashboardSummary {
  generated_at: string
  range: DashboardRange
  soc_capabilities: Capability[]
  platform: {
    active_users: number
    disabled_users: number
    locked_users: number
    active_sessions: number
    failed_logins: number
    users_without_mfa: number
  } | null
  recent_security_activity: AuditEntry[] | null
  alerts?: { hours: number; total: number; by_severity: Record<string, number>; orchestrated: number } | null
  soc: SocWidgets
  data_status: "no_data_sources" | "partial" | "complete"
}

type Missing = { available: false; reason: string }

export interface SocWidgets {
  alert_trend?: { bucket: "hour" | "day"; series: ({ t: string; total: number } & Record<string, number | string>)[]; total: number; previous: number | null }
  triage_funnel?: { received: number; ai_analysed: number; handled: number; investigated: number; in_incidents: number }
  top_assets?: { assets: { host: string; alerts: number; high: number }[] }
  response_times?: { incidents: number; median_acknowledge_s: number | null; median_contain_s: number | null; oldest_open: { id: string; ref: string; title: string; priority: string; status: string; assigned: boolean; opened: string }[] }
  alert_workflow?: { by_status: Record<string, number>; open_high_or_critical: number }
  mitre?: { top: { id: string; name: string | null; alerts: number }[] }
  investigations?: { open: number; concluded: number; verdicts: Record<string, number> }
  incidents?: { open: number; open_by_priority: Record<string, number>; unassigned: number; opened: number; closed: number }
  ai?: { provider: { name: string; model: string; validated: boolean } | null; ai_calls: Record<string, number>; orchestration_runs: Record<string, number> }
  response?: { awaiting_approval: number; ready_to_execute: number; executed: number; failed: number; playbooks_enabled: number }
  threat_intel?: Missing | { available: true; sources: number; indicators: number; indicators_new: number; threat_actors: number; kev_cves: number }
  vulnerabilities?: Missing | { available: true; active: number; by_severity: Record<string, number>; kev_cves: number; assets: number }
  detection?: { library_enabled: number; custom_enabled: number; analytics_enabled: number; hits: number }
  integrations?: { connectors: { name: string; kind: string; kind_label: string; vendor: string; enabled: boolean; health: string; last_success_at: string | null; last_error: string | null; stale: boolean }[] }
}

export interface Providers {
  local: boolean
  sso: { key: string; kind: string; display_name: string }[]
  self_service_password_reset: boolean
}
