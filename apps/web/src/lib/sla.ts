/** SLA: types and display helpers (computed by the API, see vexora/soc_operations/sla.py). */

export type SlaState = "met" | "late" | "on_track" | "at_risk" | "breached"

export interface SlaTarget {
  label: string
  state: SlaState
  due_at: string
  reached_at: string | null
  seconds_left: number | null
  overdue_seconds: number
}

export interface Sla {
  state: SlaState
  targets: Record<string, SlaTarget>
  next: (SlaTarget & { target: string }) | null
}

export interface IncidentTargets {
  acknowledge_minutes: number
  contain_minutes: number
  close_minutes: number
}

export interface SlaSettings {
  enabled: boolean
  enabled_since: string | null
  at_risk_percent: number
  incident: Record<"P1" | "P2" | "P3" | "P4", IncidentTargets>
  case: Record<"critical" | "high" | "medium" | "low" | "informational", number>
}

export const SLA_LABEL: Record<SlaState, string> = {
  met: "Met",
  late: "Met late",
  on_track: "On track",
  at_risk: "At risk",
  breached: "Breached",
}

/** Text colour per state; breached/at risk reuse the severity palette. */
export const SLA_TEXT: Record<SlaState, string> = {
  met: "text-muted-foreground",
  late: "text-sev-medium",
  on_track: "text-foreground",
  at_risk: "text-sev-high",
  breached: "text-sev-critical",
}

export const SLA_DOT: Record<SlaState, string> = {
  met: "bg-muted-foreground/50",
  late: "bg-sev-medium",
  on_track: "bg-primary",
  at_risk: "bg-sev-high",
  breached: "bg-sev-critical",
}

/** 90 → "1 h 30 min", 2880 → "2 d". Input in minutes. */
export function formatMinutes(min: number): string {
  if (min < 60) return `${min} min`
  if (min < 1440) {
    const h = Math.floor(min / 60)
    const m = min % 60
    return m ? `${h} h ${m} min` : `${h} h`
  }
  const d = Math.floor(min / 1440)
  const h = Math.floor((min % 1440) / 60)
  return h ? `${d} d ${h} h` : `${d} d`
}

export function formatSeconds(s: number): string {
  return formatMinutes(Math.max(1, Math.round(s / 60)))
}

/** One line for a target: "due in 42 min", "overdue by 2 h", "met", "met 10 min late". */
export function describeTarget(t: SlaTarget): string {
  if (t.state === "met") return "met"
  if (t.state === "late") return `met ${formatSeconds(t.overdue_seconds)} late`
  if (t.state === "breached") return `overdue by ${formatSeconds(t.overdue_seconds)}`
  return `due in ${formatSeconds(t.seconds_left ?? 0)}`
}
