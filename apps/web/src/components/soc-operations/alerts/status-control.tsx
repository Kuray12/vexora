"use client"

import { useMutation, useQueryClient } from "@tanstack/react-query"
import { Loader2 } from "lucide-react"
import { useState } from "react"
import { toast } from "sonner"

import { ALERT_STATUSES, STATUS_LABEL, type AlertStatus } from "@/components/soc-operations/alerts/severity-badge"
import { FormError } from "@/components/auth/form-bits"
import { Button } from "@/components/ui/button"
import { Textarea } from "@/components/ui/textarea"
import { api, errorLines } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import { cn } from "@/lib/utils"

const CLOSED: AlertStatus[] = ["resolved", "false_positive"]

/** Statuses the current user may move to from `current` (mirrors backend RBAC). */
export function allowedTargets(current: AlertStatus | null, can: (p: string) => boolean): AlertStatus[] {
  if (!can("alerts.update")) return []
  const canClose = can("alerts.close")
  if (current && CLOSED.includes(current) && !canClose) return []
  return ALERT_STATUSES.filter((s) => s !== current && (canClose || !CLOSED.includes(s)))
}

/**
 * Change the status of one or more alerts. A reason is required for
 * "False Positive" and recorded in the audit log for every change.
 */
export function StatusControl({ ids, current, onDone, compact }: {
  ids: string[]; current: AlertStatus | null; onDone?: () => void; compact?: boolean
}) {
  const { can } = useAuth()
  const qc = useQueryClient()
  const [target, setTarget] = useState<AlertStatus | null>(null)
  const [reason, setReason] = useState("")
  const [errors, setErrors] = useState<string[] | null>(null)
  const targets = allowedTargets(current, can)
  const save = useMutation({
    mutationFn: () => ids.length === 1
      ? api(`/alerts/${ids[0]}/status`, { method: "PATCH", body: { status: target, reason: reason || null } })
      : api("/alerts/status", { method: "POST", body: { ids, status: target, reason: reason || null } }),
    onSuccess: () => {
      toast.success(`${ids.length === 1 ? "Alert" : `${ids.length} alerts`} set to ${STATUS_LABEL[target!]}`)
      setTarget(null); setReason(""); setErrors(null)
      void qc.invalidateQueries({ queryKey: ["alerts"] })
      void qc.invalidateQueries({ queryKey: ["alert"] })
      onDone?.()
    },
    onError: (e) => setErrors(errorLines(e)),
  })
  if (targets.length === 0) {
    return can("alerts.update") ? <p className="text-[11px] text-subtle">Reopening a closed alert requires the alerts.close permission.</p> : null
  }
  const needsReason = target === "false_positive"
  return (
    <div className="flex flex-col gap-2" data-testid="status-control">
      <div className="flex flex-wrap gap-1.5" role="group" aria-label="Set status">
        {targets.map((s) => (
          <button key={s} type="button" onClick={() => { setTarget(s); setErrors(null) }} aria-pressed={target === s}
            className={cn("rounded-sm border px-2 py-1 text-xs transition-colors",
              target === s ? "border-primary bg-primary/10 text-foreground" : "text-muted-foreground hover:border-border-strong")}>
            {STATUS_LABEL[s]}
          </button>
        ))}
      </div>
      {target && (
        <>
          <Textarea aria-label="Reason" rows={compact ? 2 : 3} placeholder={needsReason ? "Why is this a false positive? (required)" : "Note (optional)"}
            value={reason} onChange={(e) => setReason(e.target.value)} className="text-xs" />
          <FormError lines={errors} />
          <div className="flex gap-2">
            <Button size="sm" onClick={() => save.mutate()} disabled={save.isPending || (needsReason && reason.trim().length < 3)}>
              {save.isPending && <Loader2 className="size-3.5 animate-spin" />} Set {STATUS_LABEL[target]}{ids.length > 1 ? ` (${ids.length})` : ""}
            </Button>
            <Button size="sm" variant="ghost" onClick={() => { setTarget(null); setReason("") }}>Cancel</Button>
          </div>
        </>
      )}
    </div>
  )
}
