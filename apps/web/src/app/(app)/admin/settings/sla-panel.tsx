"use client"

import { useState } from "react"

import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Panel } from "@/components/ui/panel"
import { Switch } from "@/components/ui/switch"
import { formatDateTime } from "@/lib/format"
import { type IncidentTargets, type SlaSettings } from "@/lib/sla"

const PRIORITIES = ["P1", "P2", "P3", "P4"] as const
const STAGES: { key: keyof IncidentTargets; label: string }[] = [
  { key: "acknowledge_minutes", label: "Acknowledge" },
  { key: "contain_minutes", label: "Contain" },
  { key: "close_minutes", label: "Close" },
]
const CASE_SEV = ["critical", "high", "medium", "low", "informational"] as const
const UNITS = [
  { key: "min", label: "min", mult: 1 },
  { key: "h", label: "hours", mult: 60 },
  { key: "d", label: "days", mult: 1440 },
] as const

function pickUnit(min: number) {
  if (min >= 1440 && min % 1440 === 0) return UNITS[2]
  if (min >= 60 && min % 60 === 0) return UNITS[1]
  return UNITS[0]
}

/** A duration in minutes, edited as number + unit. */
function DurationInput({ id, label, value, disabled, onChange }: {
  id: string; label: string; value: number; disabled: boolean; onChange: (min: number) => void
}) {
  const [unit, setUnit] = useState(() => pickUnit(value))
  const shown = value / unit.mult
  return (
    <div className="flex items-center gap-1">
      <Input id={id} aria-label={label} type="number" min={1} step="any" className="h-8 w-20 tabular-nums" disabled={disabled}
        value={Number.isInteger(shown) ? String(shown) : shown.toFixed(2)}
        onChange={(e) => {
          const n = Number(e.target.value)
          if (Number.isFinite(n) && n > 0) onChange(Math.max(1, Math.round(n * unit.mult)))
        }} />
      <select aria-label={`${label} unit`} disabled={disabled} className="h-8 rounded-md border bg-background px-1.5 text-xs"
        value={unit.key} onChange={(e) => setUnit(UNITS.find((u) => u.key === e.target.value) ?? UNITS[0])}>
        {UNITS.map((u) => <option key={u.key} value={u.key}>{u.label}</option>)}
      </select>
    </div>
  )
}

export function SlaPanel({ data, editable, saving, onSave }: {
  data: SlaSettings; editable: boolean; saving: boolean; onSave: (patch: Partial<SlaSettings>) => void
}) {
  const [s, setS] = useState<SlaSettings>(data)
  const dirty = JSON.stringify({ ...s, enabled: data.enabled }) !== JSON.stringify(data)
  const orderError = PRIORITIES.find((p) => {
    const t = s.incident[p]
    return !(t.acknowledge_minutes <= t.contain_minutes && t.contain_minutes <= t.close_minutes)
  })

  return (
    <Panel title="Service-level targets (SLA)" className="xl:col-span-2"
      description="Time allowed from when an incident or case is opened">
      <div className="flex flex-col gap-5" data-testid="sla-settings">
        <p className="text-xs text-muted-foreground">
          Only incidents and cases opened after tracking is switched on are measured. The worker checks every minute and notifies once when a target is at risk and once when it is breached (Notifications → event “SLA at risk or breached”).
        </p>
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-md border px-4 py-3">
          <div className="min-w-0">
            <div className="text-sm font-medium">Track SLA</div>
            <div className="text-xs text-muted-foreground">
              {data.enabled && data.enabled_since
                ? `Measuring incidents and cases opened since ${formatDateTime(data.enabled_since)}.`
                : "Off. Incidents and cases are not measured against targets."}
            </div>
          </div>
          <Switch aria-label="Track SLA" checked={data.enabled} disabled={!editable || saving}
            onCheckedChange={(v) => onSave({ enabled: v })} />
        </div>

        <div>
          <div className="mb-2 text-sm font-medium">Incidents, by priority</div>
          <div className="overflow-x-auto rounded-md border">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b text-left text-xs text-muted-foreground">
                  <th className="px-3 py-2 font-medium">Priority</th>
                  {STAGES.map((st) => <th key={st.key} className="px-3 py-2 font-medium">{st.label}</th>)}
                </tr>
              </thead>
              <tbody>
                {PRIORITIES.map((p) => (
                  <tr key={p} className="border-b last:border-0">
                    <td className="px-3 py-2 font-medium tabular-nums">{p}</td>
                    {STAGES.map((st) => (
                      <td key={st.key} className="px-3 py-2">
                        <DurationInput id={`sla-${p}-${st.key}`} label={`${p} ${st.label}`} disabled={!editable}
                          value={s.incident[p][st.key]}
                          onChange={(v) => setS({ ...s, incident: { ...s.incident, [p]: { ...s.incident[p], [st.key]: v } } })} />
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {orderError && (
            <p className="mt-2 text-xs text-destructive">{orderError}: acknowledge must not be longer than contain, and contain not longer than close.</p>
          )}
        </div>

        <div className="grid gap-5 lg:grid-cols-[1fr_auto]">
          <div>
            <div className="mb-2 text-sm font-medium">Cases: time to verdict, by severity</div>
            <div className="grid gap-3 sm:grid-cols-3 lg:grid-cols-5">
              {CASE_SEV.map((sev) => (
                <div key={sev}>
                  <label htmlFor={`sla-case-${sev}`} className="mb-1 block text-xs capitalize text-muted-foreground">{sev}</label>
                  <DurationInput id={`sla-case-${sev}`} label={`Case ${sev}`} disabled={!editable} value={s.case[sev]}
                    onChange={(v) => setS({ ...s, case: { ...s.case, [sev]: v } })} />
                </div>
              ))}
            </div>
          </div>
          <div>
            <label htmlFor="sla-at-risk" className="mb-2 block text-sm font-medium">At risk when</label>
            <div className="flex items-center gap-2 text-sm">
              <Input id="sla-at-risk" type="number" min={5} max={75} className="h-8 w-20 tabular-nums" disabled={!editable}
                value={String(s.at_risk_percent)} onChange={(e) => setS({ ...s, at_risk_percent: Number(e.target.value) || 25 })} />
              <span className="text-muted-foreground">% of the time is left</span>
            </div>
          </div>
        </div>

        {editable && (
          <div className="flex justify-end gap-2">
            <Button type="button" variant="outline" disabled={!dirty || saving} onClick={() => setS(data)}>Discard</Button>
            <Button type="button" disabled={!dirty || saving || Boolean(orderError)}
              onClick={() => onSave({ incident: s.incident, case: s.case, at_risk_percent: s.at_risk_percent })}>
              Save targets
            </Button>
          </div>
        )}
      </div>
    </Panel>
  )
}
