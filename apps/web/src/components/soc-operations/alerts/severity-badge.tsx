import { Badge } from "@/components/ui/badge"

const VARIANT = {
  critical: "critical",
  high: "high",
  medium: "warning",
  low: "success",
  informational: "info",
} as const

export function SeverityBadge({ severity }: { severity: string }) {
  const v = VARIANT[severity as keyof typeof VARIANT] ?? "info"
  return <Badge variant={v} className="capitalize">{severity}</Badge>
}

export function HealthBadge({ health, enabled }: { health: string; enabled: boolean }) {
  if (!enabled) return <Badge variant="info">Disabled</Badge>
  if (health === "healthy") return <Badge variant="success">Healthy</Badge>
  if (health === "degraded") return <Badge variant="warning">Degraded</Badge>
  if (health === "error") return <Badge variant="critical">Error</Badge>
  return <Badge variant="planned">Not yet synced</Badge>
}

export const ALERT_STATUSES = ["new", "investigating", "triaged", "resolved", "false_positive"] as const
export type AlertStatus = (typeof ALERT_STATUSES)[number]
export const STATUS_LABEL: Record<AlertStatus, string> = {
  new: "New", investigating: "Investigating", triaged: "Triaged", resolved: "Resolved", false_positive: "False Positive",
}
const STATUS_VARIANT = {
  new: "outline", investigating: "warning", triaged: "info", resolved: "success", false_positive: "planned",
} as const

export function AlertStatusBadge({ status }: { status: string }) {
  const s = (status in STATUS_LABEL ? status : "new") as AlertStatus
  return <Badge variant={STATUS_VARIANT[s]}>{STATUS_LABEL[s]}</Badge>
}
