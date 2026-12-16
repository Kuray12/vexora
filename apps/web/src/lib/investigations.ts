import type { Sla } from "@/lib/sla"

export type InvestigationStatus = "open" | "in_progress" | "concluded" | "closed"
export type Verdict = "true_positive" | "false_positive" | "benign" | "inconclusive"

export interface UserRef { id: string; name: string; email: string }

export interface Investigation {
  id: string
  ref: string
  number: number
  title: string
  description: string | null
  status: InvestigationStatus
  severity: string
  verdict: Verdict | null
  origin?: "manual" | "ai" | "analyst"
  verdict_source?: "analyst" | "ai" | null
  ai_assessment?: string | null
  conclusion: string | null
  assignee: UserRef | null
  created_by: UserRef | null
  alert_count: number
  created_at: string
  updated_at: string
  concluded_at: string | null
  closed_at: string | null
  sla?: Sla | null
}

export interface InvestigationEntry {
  id: string
  created_at: string
  kind: "created" | "note" | "status_change" | "assignment" | "alert_added" | "alert_removed"
    | "ai_analysis" | "copilot_question" | "copilot_answer" | "conclusion"
  body: string | null
  data: Record<string, unknown>
  author: UserRef | null
}

export interface AIJob {
  id: string
  kind: "analysis" | "copilot"
  status: "queued" | "running" | "succeeded" | "failed"
  question: string | null
  created_at: string
  finished_at: string | null
  error: string | null
  requested_by: UserRef | null
}

export interface InvestigationDetail extends Investigation {
  alerts: { id: string; title: string; severity: string; status: string; event_time: string; asset: string | null; rule_id: string | null; source: string; mitre_techniques: string[]; prescore?: number | null; prescore_reasons?: string[] | null }[]
  risk?: { score: number; band: "low" | "medium" | "high" | "critical"; factors: { label: string; points: number }[] }
  entities: { type: string; value: string; alerts: number }[]
  entries: InvestigationEntry[]
  ai_jobs: AIJob[]
  assets?: AssetRef[]
  asset_names?: Record<string, string>
  /** true when the caller lacks alerts.read: the alert list is withheld */
  alerts_restricted?: boolean
  /** true when the caller lacks assets.read: asset owner, environment and criticality are withheld */
  assets_restricted?: boolean
}

export interface AssetRef { id: string; hostname: string; criticality: string | null; environment: string | null; owner: string | null }

export const STATUS_LABEL: Record<InvestigationStatus, string> = {
  open: "Open", in_progress: "In progress", concluded: "Concluded", closed: "Closed",
}
export const VERDICT_LABEL: Record<Verdict, string> = {
  true_positive: "True positive", false_positive: "False positive", benign: "Benign", inconclusive: "Inconclusive",
}
