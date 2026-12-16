"use client"

import { formatDateTime } from "@/lib/format"
import { describeTarget, SLA_DOT, SLA_LABEL, SLA_TEXT, type Sla } from "@/lib/sla"
import { cn } from "@/lib/utils"

/** Compact cell for lists: the next open target, or the overall result once all are reached. */
export function SlaCell({ sla }: { sla: Sla | null | undefined }) {
  if (!sla) return <span className="text-xs text-subtle">—</span>
  const t = sla.next
  const state = t ? t.state : sla.state
  return (
    <span className="inline-flex flex-col leading-tight" data-testid="sla-cell"
      title={Object.values(sla.targets).map((x) => `${x.label}: ${SLA_LABEL[x.state]} (due ${formatDateTime(x.due_at)})`).join("\n")}>
      <span className={cn("inline-flex items-center gap-1.5 text-xs font-medium", SLA_TEXT[state])}>
        <span className={cn("size-1.5 rounded-full", SLA_DOT[state])} aria-hidden />
        {SLA_LABEL[state]}
      </span>
      <span className="text-[11px] text-muted-foreground">
        {t ? `${t.label} ${describeTarget(t)}` : sla.state === "met" ? "all targets met" : "closed, some late"}
      </span>
    </span>
  )
}

/** Detail block: one row per target with due time and outcome. */
export function SlaTargets({ sla }: { sla: Sla }) {
  return (
    <ol className="flex flex-col divide-y" data-testid="sla-targets">
      {Object.entries(sla.targets).map(([key, t]) => (
        <li key={key} className="flex items-center justify-between gap-3 py-2 text-sm first:pt-0 last:pb-0">
          <div className="min-w-0">
            <div className="font-medium">{t.label}</div>
            <div className="text-xs text-muted-foreground">
              Due {formatDateTime(t.due_at)}
              {t.reached_at ? ` · reached ${formatDateTime(t.reached_at)}` : ""}
            </div>
          </div>
          <div className="shrink-0 text-right">
            <div className={cn("inline-flex items-center gap-1.5 text-xs font-medium", SLA_TEXT[t.state])}>
              <span className={cn("size-1.5 rounded-full", SLA_DOT[t.state])} aria-hidden />
              {SLA_LABEL[t.state]}
            </div>
            <div className="text-[11px] text-muted-foreground">{describeTarget(t)}</div>
          </div>
        </li>
      ))}
    </ol>
  )
}
