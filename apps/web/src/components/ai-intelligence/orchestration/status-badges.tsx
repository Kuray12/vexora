import { Badge } from "@/components/ui/badge"
import type { RunStatus, StepStatus } from "@/lib/orchestration"

type Variant = "success" | "critical" | "high" | "warning" | "info" | "planned" | "outline" | "secondary"

const RUN: Record<RunStatus, [Variant, string]> = {
  running: ["outline", "Running"],
  paused: ["warning", "Paused"],
  completed: ["success", "Completed"],
  blocked: ["warning", "Blocked by dependency"],
  failed: ["critical", "Failed"],
  cancelled: ["info", "Cancelled"],
  rejected: ["info", "Rejected"],
}

const STEP: Record<StepStatus, [Variant, string]> = {
  pending: ["planned", "Pending"],
  queued: ["outline", "Queued"],
  running: ["outline", "Running"],
  succeeded: ["success", "Succeeded"],
  failed: ["critical", "Failed"],
  blocked: ["warning", "Blocked"],
  skipped: ["info", "Skipped"],
  cancelled: ["info", "Cancelled"],
}

export function RunStatusBadge({ status }: { status: RunStatus }) {
  const [v, label] = RUN[status] ?? ["outline", status]
  return <Badge variant={v}>{status === "running" && <span className="size-1.5 animate-pulse rounded-full bg-primary" />}{label}</Badge>
}

export function StepStatusBadge({ status }: { status: StepStatus }) {
  const [v, label] = STEP[status] ?? ["outline", status]
  return <Badge variant={v}>{status === "running" && <span className="size-1.5 animate-pulse rounded-full bg-primary" />}{label}</Badge>
}

export function PriorityBadge({ priority }: { priority: string }) {
  const v: Variant = priority === "P1" ? "critical" : priority === "P2" ? "high" : priority === "P3" ? "warning" : "info"
  return <Badge variant={v} title="Rule-based ordinal priority (not a probability)">{priority}</Badge>
}
