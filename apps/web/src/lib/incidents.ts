import type { UserRef } from "@/lib/investigations"

export const INCIDENT_STATUSES = ["new", "acknowledged", "containment", "eradication", "recovery", "closed"] as const
export type IncidentStatus = (typeof INCIDENT_STATUSES)[number]
export const STATUS_LABEL: Record<IncidentStatus, string> = {
  new: "New", acknowledged: "Acknowledged", containment: "Containment", eradication: "Eradication", recovery: "Recovery", closed: "Closed",
}
export const CATEGORIES = {
  malware: "Malware", unauthorized_access: "Unauthorized access", account_compromise: "Account compromise",
  data_exfiltration: "Data exfiltration", denial_of_service: "Denial of service", phishing: "Phishing", insider: "Insider",
  policy_violation: "Policy violation", vulnerability_exploitation: "Vulnerability exploitation", other: "Other",
} as const
export const RESOLUTIONS = { resolved: "Resolved", false_positive: "False positive", duplicate: "Duplicate", accepted_risk: "Accepted risk" } as const
export const ESCALATION_LABELS = ["L1", "L2", "L3/IR", "Management"] as const

export interface Incident {
  id: string
  ref: string
  number: number
  title: string
  summary: string | null
  severity: string
  priority: "P1" | "P2" | "P3" | "P4"
  category: keyof typeof CATEGORIES
  status: IncidentStatus
  resolution: keyof typeof RESOLUTIONS | null
  lessons_learned: string | null
  escalation_level: number
  escalation_label: string
  assignee: UserRef | null
  created_by: UserRef | null
  detected_at: string
  acknowledged_at: string | null
  contained_at: string | null
  recovered_at: string | null
  closed_at: string | null
  created_at: string
  updated_at: string
  metrics: { time_to_acknowledge: number | null; time_to_contain: number | null; time_to_recover: number | null; time_to_close: number | null }
  open_tasks: number
  links: { investigation: number; alert: number }
}

export interface IncidentDetail extends Incident {
  investigations: { id: string; ref: string; title: string; status: string; verdict: string | null; conclusion: string | null }[]
  alerts: { id: string; title: string; severity: string; status: string; event_time: string; asset: string | null; rule_id: string | null; direct: boolean }[]
  entities: { id: string; type: string; value: string; alerts: number }[]
  mitre_techniques: string[]
  tasks: { id: string; title: string; phase: string; status: "open" | "done" | "cancelled"; assignee: UserRef | null; created_at: string; done_at: string | null }[]
  entries: { id: string; created_at: string; kind: string; body: string | null; data: Record<string, unknown>; author: UserRef | null }[]
  evidence: { id: string; filename: string; description: string | null; size: number; sha256: string; content_type: string; uploaded_by: string; created_at: string }[]
  response_actions: {
    id: string; capability: string; target: string; connector: string; status: string; reason: string
    requested_by: string; created_at: string; reviewed_by: string | null; reviewed_at: string | null
    review_note: string | null; executed_by: string | null; executed_at: string | null; error: string | null; plan_sha256: string
  }[]
}

export function duration(seconds: number | null): string {
  if (seconds == null) return "—"
  const d = Math.floor(seconds / 86400), h = Math.floor((seconds % 86400) / 3600), m = Math.floor((seconds % 3600) / 60)
  return d ? `${d}d ${h}h` : h ? `${h}h ${m}m` : `${m}m`
}
