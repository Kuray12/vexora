import { Badge } from "@/components/ui/badge"
import { STATUS_LABEL, VERDICT_LABEL, type InvestigationStatus, type Verdict } from "@/lib/investigations"

const STATUS_VARIANT = { open: "outline", in_progress: "warning", concluded: "info", closed: "success" } as const
const VERDICT_VARIANT = { true_positive: "critical", false_positive: "planned", benign: "success", inconclusive: "warning" } as const

export function InvestigationStatusBadge({ status }: { status: InvestigationStatus }) {
  return <Badge variant={STATUS_VARIANT[status]}>{STATUS_LABEL[status]}</Badge>
}

export function VerdictBadge({ verdict }: { verdict: Verdict | null }) {
  if (!verdict) return null
  return <Badge variant={VERDICT_VARIANT[verdict]}>{VERDICT_LABEL[verdict]}</Badge>
}
