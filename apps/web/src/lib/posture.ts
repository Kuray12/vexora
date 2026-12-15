import type { SocWidgets } from "@/lib/types"

/** One deduction from the posture score, shown to the user so the number is explainable. */
export interface PostureFactor {
  label: string
  count: number
  points: number
}

export type Posture =
  | { score: number; grade: "Excellent" | "Good" | "Fair" | "At risk"; factors: PostureFactor[] }
  /** Nothing is monitored yet: an empty installation is not "secure", so there is no score. */
  | { score: null; grade: "No data"; factors: [] }

// [label, count, points per item, cap]
type Rule = [string, number, number, number]

/**
 * Security posture score (0–100) computed only from open work in this installation.
 * It starts at 100 and loses capped points per open problem; every deduction is listed.
 * Without an enabled data source there is nothing to measure, so no score is given.
 */
export function postureScore(s: SocWidgets): Posture {
  const connectors = s.integrations?.connectors ?? []
  if (!connectors.some((c) => c.enabled)) return { score: null, grade: "No data", factors: [] }
  const rules: Rule[] = [
    ["Critical (P1) incidents open", s.incidents?.open_by_priority.P1 ?? 0, 15, 45],
    ["High (P2) incidents open", s.incidents?.open_by_priority.P2 ?? 0, 5, 20],
    ["Data sources failing", connectors.filter((c) => c.enabled && c.health === "error").length, 10, 20],
    ["High / critical alerts not handled", s.alert_workflow?.open_high_or_critical ?? 0, 1, 20],
    ["Incidents without an owner", s.incidents?.unassigned ?? 0, 5, 10],
    ["Data sources not synced recently", connectors.filter((c) => c.stale).length, 3, 9],
    ["Response actions waiting", (s.response?.awaiting_approval ?? 0) + (s.response?.ready_to_execute ?? 0), 2, 6],
  ]
  const factors = rules
    .filter(([, count]) => count > 0)
    .map(([label, count, each, cap]) => ({ label, count, points: Math.min(cap, count * each) }))
  const score = Math.max(0, 100 - factors.reduce((a, f) => a + f.points, 0))
  const grade = score >= 85 ? "Excellent" : score >= 70 ? "Good" : score >= 50 ? "Fair" : "At risk"
  return { score, grade, factors }
}
