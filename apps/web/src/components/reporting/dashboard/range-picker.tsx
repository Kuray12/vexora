"use client"

import { usePathname, useRouter, useSearchParams } from "next/navigation"
import { useState } from "react"
import { Check, Clock } from "lucide-react"

import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover"
import { cn } from "@/lib/utils"

/** Alerts and activity are kept this long; ranges cannot reach further back. */
export const RETENTION_DAYS = 90
const PRESETS: { key: string; chip: string; label: string }[] = [
  { key: "24h", chip: "24h", label: "Last 24 hours" },
  { key: "7d", chip: "7d", label: "Last 7 days" },
  { key: "30d", chip: "30d", label: "Last 30 days" },
  { key: "90d", chip: "90d", label: "Last 90 days" },
]
const DAY = 86_400_000

const ymd = (d: Date) => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`
const startOf = (v: string) => new Date(`${v}T00:00:00`)
const endOf = (v: string) => new Date(`${v}T23:59:59`)
const short = (v: string) => startOf(v).toLocaleDateString(undefined, { day: "numeric", month: "short" })

export interface DashboardRangeQuery { range?: string; start?: string; end?: string }

/** The range in the URL: ?range=30d, or ?from=YYYY-MM-DD&to=YYYY-MM-DD (local days). */
export function useDashboardRange(): DashboardRangeQuery & { key: string } {
  const p = useSearchParams()
  const from = p.get("from"), to = p.get("to")
  if (from && to && /^\d{4}-\d{2}-\d{2}$/.test(from) && /^\d{4}-\d{2}-\d{2}$/.test(to)) {
    return { start: startOf(from).toISOString(), end: endOf(to).toISOString(), key: `${from}_${to}` }
  }
  const r = p.get("range")
  const range = PRESETS.some((x) => x.key === r) ? r! : "7d"
  return { range, key: range }
}

/** One compact chip ("7d"); presets as rows, the custom range below a hairline. */
export function RangePicker() {
  const router = useRouter()
  const pathname = usePathname()
  const p = useSearchParams()
  const from = p.get("from"), to = p.get("to")
  const custom = !!(from && to)
  const current = custom ? "custom" : PRESETS.some((x) => x.key === p.get("range")) ? p.get("range")! : "7d"
  // "today" is fixed when the picker mounts (render must stay pure)
  const [bounds] = useState(() => {
    const now = Date.now()
    return { today: ymd(new Date(now)), oldest: ymd(new Date(now - (RETENTION_DAYS - 1) * DAY)), twoWeeks: ymd(new Date(now - 13 * DAY)) }
  })
  const { today, oldest } = bounds
  const [open, setOpen] = useState(false)
  const [a, setA] = useState(from ?? bounds.twoWeeks)
  const [b, setB] = useState(to ?? today)

  const days = Math.round((startOf(b).getTime() - startOf(a).getTime()) / DAY) + 1
  const problem = !a || !b ? "Pick both dates."
    : a > b ? "The start date is after the end date."
    : a < oldest ? `Data is kept ${RETENTION_DAYS} days: start on or after ${short(oldest)}.`
    : b > today ? "The end date is in the future."
    : days > RETENTION_DAYS ? `At most ${RETENTION_DAYS} days (this is ${days}).`
    : null

  const go = (q: Record<string, string>) => { router.replace(`${pathname}?${new URLSearchParams(q)}`, { scroll: false }); setOpen(false) }
  const chip = custom ? `${short(from!)} – ${short(to!)}` : PRESETS.find((x) => x.key === current)!.chip

  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger asChild>
        <button type="button" data-testid="range-picker" aria-label={`Time range: ${custom ? chip : PRESETS.find((x) => x.key === current)!.label}`}
          className="inline-flex h-8 items-center gap-1.5 rounded-md border bg-card px-2.5 text-xs font-medium shadow-xs transition-colors hover:bg-muted focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none">
          <Clock className="size-3.5 text-primary" aria-hidden /> {chip}
        </button>
      </PopoverTrigger>
      <PopoverContent align="end" className="w-80 p-1.5">
        <ul role="listbox" aria-label="Time range" className="flex flex-col">
          {PRESETS.map((x) => (
            <li key={x.key}>
              <button type="button" role="option" aria-selected={current === x.key} onClick={() => go({ range: x.key })}
                className={cn("flex w-full items-center gap-2 rounded px-2 py-1.5 text-left text-[13px] hover:bg-muted", current === x.key && "font-semibold")}>
                <span className="flex-1">{x.label}</span>
                {current === x.key && <Check className="size-4 text-primary" strokeWidth={2.5} aria-hidden />}
              </button>
            </li>
          ))}
        </ul>
        <form className="mt-1.5 grid gap-2 border-t px-2 pt-2.5 pb-1.5" onSubmit={(e) => { e.preventDefault(); if (!problem) go({ from: a, to: b }) }}>
          <p className="flex items-center justify-between text-[13px]"><span className={cn(custom && "font-semibold")}>Custom range</span>{custom && <Check className="size-4 text-primary" strokeWidth={2.5} aria-hidden />}</p>
          <div className="grid grid-cols-2 gap-2">
            <div className="grid gap-1"><Label htmlFor="range-from" className="text-[11px] text-muted-foreground">From</Label>
              <Input id="range-from" type="date" className="h-8 px-2 text-xs" min={oldest} max={today} value={a} onChange={(e) => setA(e.target.value)} /></div>
            <div className="grid gap-1"><Label htmlFor="range-to" className="text-[11px] text-muted-foreground">To</Label>
              <Input id="range-to" type="date" className="h-8 px-2 text-xs" min={oldest} max={today} value={b} onChange={(e) => setB(e.target.value)} /></div>
          </div>
          <p className={cn("text-[11px]", problem ? "text-sev-high" : "text-subtle")} role={problem ? "alert" : undefined}>
            {problem ?? `${days} day${days === 1 ? "" : "s"} · up to ${RETENTION_DAYS} days within retention`}
          </p>
          <Button size="sm" type="submit" className="h-7" disabled={!!problem}>Apply</Button>
        </form>
      </PopoverContent>
    </Popover>
  )
}
