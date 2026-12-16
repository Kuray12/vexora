import type { UserRef } from "@/lib/investigations"
import type { Sla } from "@/lib/sla"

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
  sla?: Sla | null
}

export interface IncidentDetail extends Incident {
  investigations: { id: string; ref: string; title: string; status: string; verdict: string | null; conclusion: string | null }[]
  alerts: { id: string; title: string; severity: string; status: string; event_time: string; asset: string | null; rule_id: string | null; direct: boolean }[]
  entities: { id: string; type: string; value: string; alerts: number }[]
  mitre_techniques: string[]
  kill_chain: { steps: { tactic: string; first_seen: string; alert_ids: string[] }[]; follows_kill_chain_order: boolean; note: string }
  tasks: { id: string; title: string; phase: string; status: "open" | "done" | "cancelled"; assignee: UserRef | null; created_at: string; done_at: string | null }[]
  entries: { id: string; created_at: string; kind: string; body: string | null; data: Record<string, unknown>; author: UserRef | null }[]
  evidence: { id: string; filename: string; description: string | null; size: number; sha256: string; content_type: string; uploaded_by: string; created_at: string }[]
  response_actions_total: number
  /** true when the caller lacks every response.* permission: response data is withheld */
  response_actions_restricted?: boolean
  /** true when the caller lacks investigation.read: linked investigations are withheld */
  investigations_restricted?: boolean
  /** true when the caller lacks alerts.read: the alert list is withheld */
  alerts_restricted?: boolean
  response_action_groups: { capability: string; target: string; connector: string; by_status: Record<string, number> }[]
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

export type ResponseActionRow = IncidentDetail["response_actions"][number]
export const PENDING_ACTION = ["requested", "approved", "executing"] as const

export const actionKey = (a: { capability: string; target: string; connector: string }) =>
  `${a.capability}\u0000${a.target}\u0000${a.connector}`

/** Response actions grouped by what they did (capability, target, connector); newest group first. */
export function groupActions(actions: ResponseActionRow[]): {
  key: string; capability: string; target: string; connector: string
  latest: ResponseActionRow; attempts: ResponseActionRow[]; failed: number
}[] {
  const groups = new Map<string, ResponseActionRow[]>()
  for (const a of actions) {
    const key = actionKey(a)
    groups.set(key, [...(groups.get(key) ?? []), a])
  }
  return [...groups.entries()]
    .map(([key, rows]) => {
      const attempts = [...rows].sort((x, y) => y.created_at.localeCompare(x.created_at))
      const latest = attempts[0]
      return {
        key, capability: latest.capability, target: latest.target, connector: latest.connector, latest, attempts,
        failed: attempts.filter((a) => a.status === "failed").length,
      }
    })
    .sort((x, y) => y.latest.created_at.localeCompare(x.latest.created_at))
}

export const KILL_CHAIN = [
  "reconnaissance", "resource development", "initial access", "execution", "persistence", "privilege escalation",
  "defense evasion", "credential access", "discovery", "lateral movement", "collection", "command and control",
  "exfiltration", "impact",
] as const

/** Time spent in each lifecycle stage, from the recorded stage timestamps (stages without one are skipped). */
export function stageDurations(
  marks: { stage: IncidentStatus; at: string | null }[], end: number,
): { stage: IncidentStatus; start: number; seconds: number }[] {
  const known = marks.filter((m) => m.at).map((m) => ({ stage: m.stage, t: Date.parse(m.at!) })).filter((m) => Number.isFinite(m.t))
  return known.map((m, i) => {
    const until = i + 1 < known.length ? known[i + 1].t : end
    return { stage: m.stage, start: m.t, seconds: Math.max(0, (until - m.t) / 1000) }
  }).filter((s, i, all) => s.seconds > 0 || i === all.length - 1)
}
