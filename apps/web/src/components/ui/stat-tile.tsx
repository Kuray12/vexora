import { CircleDashed } from "lucide-react"
import type { ReactNode } from "react"

import { cn } from "@/lib/utils"

type Tone = "default" | "critical" | "high" | "warning" | "success"

const toneClass: Record<Tone, string> = {
  default: "text-foreground",
  critical: "text-sev-critical",
  high: "text-sev-high",
  warning: "text-sev-medium",
  success: "text-sev-low",
}

/**
 * A single metric. Renders a real value, or an explicit "unavailable" state.
 * There is intentionally no prop for trend arrows or sample values.
 */
export function StatTile({
  label,
  value,
  hint,
  tone = "default",
  unit,
  unavailable,
  icon,
}: {
  label: string
  value?: number | null
  /** Appended to the value, e.g. "%". */
  unit?: string
  hint?: ReactNode
  tone?: Tone
  /** Reason the metric has no data source yet. */
  unavailable?: string
  icon?: ReactNode
}) {
  return (
    <div className="flex min-h-[92px] flex-col justify-between rounded-lg border bg-card px-4 py-3">
      <div className="flex items-center justify-between gap-2 text-xs font-medium text-muted-foreground">
        <span className="truncate">{label}</span>
        {icon}
      </div>
      {unavailable ? (
        <div className="flex items-center gap-1.5 text-xs text-subtle">
          <CircleDashed className="size-3.5 shrink-0" aria-hidden />
          <span className="truncate" title={unavailable}>{unavailable}</span>
        </div>
      ) : (
        <div className={cn("tabular text-2xl font-semibold leading-8", toneClass[tone])}>
          {value ?? "—"}
          {value !== null && value !== undefined && unit}
        </div>
      )}
      {hint && !unavailable && <div className="truncate text-[11px] text-subtle">{hint}</div>}
    </div>
  )
}
