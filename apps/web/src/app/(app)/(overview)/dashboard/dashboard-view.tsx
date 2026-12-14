"use client"

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import Link from "next/link"
import { useMemo, useState, useSyncExternalStore } from "react"
import { ArrowUpRight, Check, CircleDashed, EyeOff, GripVertical, Info, LayoutDashboard, LayoutGrid, Plus, RefreshCw, RotateCcw, SlidersHorizontal, X } from "lucide-react"
import { toast } from "sonner"

import { PageHeader } from "@/components/layout/page-header"
import { CommandCenter } from "@/components/reporting/dashboard/command-center"
import { DEFAULT_LAYOUT, inRange, StatusBanner, WIDGET_INDEX, WIDGETS, type LayoutItem, type Size } from "@/components/reporting/dashboard/widgets"
import { RangePicker, useDashboardRange } from "@/components/reporting/dashboard/range-picker"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { ErrorState, LoadingState } from "@/components/ui/states"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import { api } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import { formatDateTime, formatRelative } from "@/lib/format"
import { cn } from "@/lib/utils"
import type { DashboardSummary } from "@/lib/types"

const SPAN: Record<Size, string> = { s: "xl:col-span-4 md:col-span-3", m: "xl:col-span-6 md:col-span-6", l: "xl:col-span-12 md:col-span-6" }
const SIZE_LABEL: Record<Size, string> = { s: "⅓", m: "½", l: "Full" }

type View = "command" | "widgets"
const VIEW_KEY = "vexora.dashboard.view"

const viewListeners = new Set<() => void>()

/** Command center by default; the customisable widget grid stays one click away. */
function useDashboardView(): [View, (v: View) => void] {
  const view = useSyncExternalStore<View>(
    (cb) => { viewListeners.add(cb); return () => { viewListeners.delete(cb) } },
    () => (localStorage.getItem(VIEW_KEY) === "widgets" ? "widgets" : "command"),
    () => "command",
  )
  return [view, (v) => { localStorage.setItem(VIEW_KEY, v); viewListeners.forEach((cb) => cb()) }]
}

function ViewSwitch({ view, onChange }: { view: View; onChange: (v: View) => void }) {
  const opts: [View, string, typeof LayoutDashboard][] = [["command", "Command center", LayoutDashboard], ["widgets", "Widgets", LayoutGrid]]
  return (
    <div className="flex rounded-md border p-0.5" role="radiogroup" aria-label="Dashboard view">
      {opts.map(([v, label, Icon]) => (
        <button key={v} type="button" role="radio" aria-checked={view === v} onClick={() => onChange(v)}
          className={cn("flex items-center gap-1 rounded px-2 py-1 text-xs", view === v ? "bg-primary text-primary-foreground" : "text-muted-foreground hover:bg-muted")}>
          <Icon className="size-3.5" aria-hidden />{label}
        </button>
      ))}
    </div>
  )
}

export function DashboardView() {
  const { can } = useAuth()
  const qc = useQueryClient()
  const rng = useDashboardRange()
  const q = useQuery({
    queryKey: ["dashboard", "summary", rng.key],
    queryFn: () => api<DashboardSummary>("/dashboard/summary", { query: { range: rng.range, start: rng.start, end: rng.end } }),
    refetchInterval: 60_000,
    placeholderData: (prev) => prev,
  })
  const saved = useQuery({
    queryKey: ["dashboard", "layout"],
    queryFn: () => api<{ widgets: LayoutItem[] | null }>("/dashboard/layout"),
    staleTime: Infinity,
  })
  const [draft, setDraft] = useState<LayoutItem[] | null>(null)
  const [dragId, setDragId] = useState<string | null>(null)
  const editing = draft !== null
  const [view, setView] = useDashboardView()

  const layout = useMemo(() => {
    const base = draft ?? saved.data?.widgets ?? DEFAULT_LAYOUT
    return base.filter((i) => WIDGET_INDEX[i.id])
  }, [draft, saved.data])

  const save = useMutation({
    mutationFn: (widgets: LayoutItem[]) => api<{ widgets: LayoutItem[] }>("/dashboard/layout", { method: "PUT", body: { widgets } }),
    onSuccess: (r) => { qc.setQueryData(["dashboard", "layout"], r); setDraft(null); toast.success("Dashboard layout saved") },
    onError: (e) => toast.error(e instanceof Error ? e.message : "Could not save the layout"),
  })
  const reset = useMutation({
    mutationFn: () => api<void>("/dashboard/layout", { method: "DELETE" }),
    onSuccess: () => { qc.setQueryData(["dashboard", "layout"], { widgets: null }); setDraft(null); toast.success("Default layout restored") },
    onError: (e) => toast.error(e instanceof Error ? e.message : "Could not reset the layout"),
  })

  const d = q.data
  const visible = d ? layout.filter((i) => WIDGET_INDEX[i.id].available(d)) : []
  const hidden = d ? WIDGETS.filter((w) => w.available(d) && !layout.some((i) => i.id === w.id)) : []

  const move = (from: string, to: string) => setDraft((cur) => {
    const list = [...(cur ?? layout)]
    const a = list.findIndex((i) => i.id === from), b = list.findIndex((i) => i.id === to)
    if (a < 0 || b < 0 || a === b) return list
    const [it] = list.splice(a, 1)
    list.splice(b, 0, it)
    return list
  })
  const step = (id: string, dir: -1 | 1) => {
    const idx = visible.findIndex((i) => i.id === id)
    const other = visible[idx + dir]
    if (other) move(id, other.id)
  }
  const patch = (fn: (l: LayoutItem[]) => LayoutItem[]) => setDraft((cur) => fn([...(cur ?? layout)]))

  return (
    <>
      <PageHeader
        title="Dashboard"
        description={d ? <span className="inline-flex flex-wrap items-center gap-x-2"><span className="inline-flex items-center gap-1.5"><span className="relative flex size-2"><span className="absolute inline-flex size-full animate-ping rounded-full bg-emerald-500/60 motion-reduce:hidden" /><span className="relative inline-flex size-2 rounded-full bg-emerald-500" /></span>Live</span><span className="text-subtle">·</span><span>Showing {inRange(d)}</span><span className="text-subtle">·</span><span title={formatDateTime(d.generated_at)}>updated {formatRelative(d.generated_at)}</span></span> : "Security posture computed only from data that exists in this installation."}
        meta={d?.data_status === "no_data_sources" && <Badge variant="planned">No security data source connected</Badge>}
        actions={editing ? (
          <>
            <Button variant="ghost" size="sm" onClick={() => reset.mutate()} disabled={reset.isPending || !saved.data?.widgets}>
              <RotateCcw className="size-3.5" /> Default layout
            </Button>
            <Button variant="outline" size="sm" onClick={() => setDraft(null)}><X className="size-3.5" /> Cancel</Button>
            <Button size="sm" onClick={() => save.mutate(layout)} disabled={save.isPending}><Check className="size-3.5" /> Save layout</Button>
          </>
        ) : (
          <>
            <ViewSwitch view={view} onChange={setView} />
            <RangePicker />
            {view === "widgets" && (
              <Button variant="outline" size="sm" onClick={() => setDraft(layout)} disabled={!d}>
                <SlidersHorizontal className="size-3.5" /> Customize
              </Button>
            )}
            <Button variant="outline" size="sm" onClick={() => void q.refetch()} disabled={q.isFetching} aria-label="Refresh">
              <RefreshCw className={q.isFetching ? "size-3.5 animate-spin" : "size-3.5"} />
            </Button>
          </>
        )}
      />

      {q.isPending ? (
        <LoadingState />
      ) : q.isError && !d ? (
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      ) : d ? (
        <div className={cn("flex flex-col gap-4 transition-opacity", q.isFetching && !q.isPending && "opacity-80")}>
          {!editing && <StatusBanner d={d} />}
          {d.soc_capabilities.length > 0 && !editing && (
            <section className="rounded-lg border border-dashed px-4 py-3">
              <p className="text-[13px] font-medium">Some figures are not available yet</p>
              <p className="mt-0.5 text-xs text-muted-foreground">VEXORA does not show placeholder security metrics. These appear once a SIEM, EDR or firewall connector is synchronising alerts.</p>
              <ul className="mt-2 flex flex-wrap gap-x-4 gap-y-1">
                {d.soc_capabilities.map((c) => (
                  <li key={c.key} className="flex items-center gap-1.5 text-xs text-muted-foreground" title={c.reason ?? undefined}>
                    <CircleDashed className="size-3 text-subtle" aria-hidden /> {c.label}
                  </li>
                ))}
                {can("integrations.read") && <li><Link href="/integrations/siem" className="text-xs text-primary hover:underline">Connect a source →</Link></li>}
              </ul>
            </section>
          )}

          {view === "command" && !editing ? <CommandCenter d={d} /> : (<>
          {editing && (
            <section className="rounded-lg border bg-muted/40 px-4 py-3" aria-label="Customize dashboard">
              <p className="text-xs text-muted-foreground">Drag a card by its handle (or use the arrows) to reorder, pick a width, hide what you do not need. The layout is saved to your account.</p>
              {hidden.length > 0 && (
                <div className="mt-2.5 flex flex-wrap items-center gap-2">
                  <span className="text-xs text-subtle">Hidden:</span>
                  {hidden.map((w) => (
                    <Button key={w.id} variant="outline" size="sm" className="h-7 text-xs" onClick={() => patch((l) => [...l, { id: w.id, size: w.defaultSize }])}>
                      <Plus className="size-3" /> {w.title}
                    </Button>
                  ))}
                </div>
              )}
            </section>
          )}

          <div className="grid grid-cols-1 gap-4 md:grid-cols-6 xl:grid-cols-12">
            {visible.map((item, idx) => {
              const w = WIDGET_INDEX[item.id]
              return (
                <section
                  key={item.id}
                  aria-label={w.title}
                  data-testid={`widget-${item.id}`}
                  className={cn(
                    "flex min-w-0 flex-col rounded-xl border bg-card shadow-xs transition-shadow hover:shadow-sm",
                    SPAN[item.size],
                    editing && "ring-offset-2 ring-offset-background",
                    editing && dragId === item.id && "opacity-50",
                    editing && dragId && dragId !== item.id && "hover:ring-2 hover:ring-primary/40",
                  )}
                  draggable={editing}
                  onDragStart={(e) => { setDragId(item.id); e.dataTransfer.effectAllowed = "move" }}
                  onDragEnd={() => setDragId(null)}
                  onDragOver={(e) => { if (editing && dragId) e.preventDefault() }}
                  onDrop={(e) => { e.preventDefault(); if (dragId) move(dragId, item.id); setDragId(null) }}
                >
                  <header className="flex items-center gap-2.5 px-4 pt-3.5 pb-1">
                    {editing && <GripVertical className="size-4 shrink-0 cursor-grab text-subtle" aria-hidden />}
                    <span className="flex size-7 shrink-0 items-center justify-center rounded-md border bg-muted/50 text-muted-foreground"><w.icon className="size-3.5" aria-hidden /></span>
                    <div className="min-w-0 flex-1">
                      <h2 className="flex items-center gap-1 truncate text-[13px] font-semibold">{w.title}
                        <Tooltip>
                          <TooltipTrigger asChild><button type="button" aria-label={`What is ${w.title}?`} className="text-subtle hover:text-foreground"><Info className="size-3" /></button></TooltipTrigger>
                          <TooltipContent className="max-w-64 text-xs leading-snug">{w.explain}</TooltipContent>
                        </Tooltip>
                      </h2>
                      {item.id !== "posture" && <p className="truncate text-[11px] text-subtle">{typeof w.hint === "function" ? w.hint(d) : w.hint}</p>}
                    </div>
                    {editing ? (
                      <div className="flex shrink-0 items-center gap-1">
                        <div className="flex rounded-md border p-0.5" role="radiogroup" aria-label={`Width of ${w.title}`}>
                          {(["s", "m", "l"] as Size[]).map((s) => (
                            <button key={s} type="button" role="radio" aria-checked={item.size === s}
                              className={cn("rounded px-1.5 text-[11px] leading-5", item.size === s ? "bg-primary text-primary-foreground" : "text-muted-foreground hover:bg-muted")}
                              onClick={() => patch((l) => l.map((x) => x.id === item.id ? { ...x, size: s } : x))}>{SIZE_LABEL[s]}</button>
                          ))}
                        </div>
                        <Button variant="ghost" size="icon" className="size-7" aria-label={`Move ${w.title} earlier`} disabled={idx === 0} onClick={() => step(item.id, -1)}>↑</Button>
                        <Button variant="ghost" size="icon" className="size-7" aria-label={`Move ${w.title} later`} disabled={idx === visible.length - 1} onClick={() => step(item.id, 1)}>↓</Button>
                        <Button variant="ghost" size="icon" className="size-7" aria-label={`Hide ${w.title}`} onClick={() => patch((l) => l.filter((x) => x.id !== item.id))}><EyeOff className="size-3.5" /></Button>
                      </div>
                    ) : w.link && (
                      <Link href={w.link.href} className="flex shrink-0 items-center gap-0.5 text-[11px] text-muted-foreground hover:text-foreground">
                        {w.link.label} <ArrowUpRight className="size-3" />
                      </Link>
                    )}
                  </header>
                  <div className={cn("flex-1 px-4 pt-2 pb-4", editing && "pointer-events-none select-none")}>{w.render(d, item.size)}</div>
                </section>
              )
            })}
          </div>
          {visible.length === 0 && (
            <p className="rounded-lg border border-dashed px-4 py-8 text-center text-sm text-muted-foreground">
              Every card is hidden. {editing ? "Add one from the list above." : <button type="button" className="text-primary hover:underline" onClick={() => setDraft(layout)}>Customize the dashboard</button>}
            </p>
          )}

          </>)}

          <p className="text-[11px] text-subtle">Updated {formatDateTime(d.generated_at)} · refreshes every minute · alerts and activity are kept 90 days</p>
        </div>
      ) : null}
    </>
  )
}
