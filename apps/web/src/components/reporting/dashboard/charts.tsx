"use client"

/**
 * Small, dependency-free SVG charts for the dashboard.
 *
 * Rules (dataviz method): one axis, thin marks, 2px surface gaps between fills,
 * hairline recessive grid, hover tooltip on every mark plus a table view, colours from
 * validated tokens (severity = ordinal ramp, low -> critical), text never in series colour.
 */

import { useEffect, useId, useRef, useState, type ReactNode } from "react"

export const SEV_ORDER = ["critical", "high", "medium", "low", "informational"] as const
export type Sev = (typeof SEV_ORDER)[number]
export const SEV_FILL: Record<Sev, string> = {
  critical: "var(--sev-ramp-4)",
  high: "var(--sev-ramp-3)",
  medium: "var(--sev-ramp-2)",
  low: "var(--sev-ramp-1)",
  informational: "var(--sev-ramp-info)",
}
export const SEV_LABEL: Record<Sev, string> = { critical: "Critical", high: "High", medium: "Medium", low: "Low", informational: "Info" }

export function fmt(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(n >= 10_000_000 ? 0 : 1)}M`
  return n >= 10_000 ? `${(n / 1000).toFixed(n >= 100_000 ? 0 : 1)}k` : n.toLocaleString()
}

function Tooltip({ x, y, children }: { x: number | string; y: number; children: ReactNode }) {
  return (
    <div role="tooltip" className="pointer-events-none absolute z-10 min-w-36 -translate-x-1/2 -translate-y-full rounded-md border bg-popover px-2.5 py-1.5 text-[11px] shadow-md"
      style={{ left: x, top: y - 8 }}>{children}</div>
  )
}

/** 24-point sparkline: 2px line, faint area, last point marked. */
export function Sparkline({ values, label, width = 132, height = 32 }: { values: number[]; label: string; width?: number; height?: number }) {
  const id = useId()
  const max = Math.max(1, ...values)
  const step = values.length > 1 ? width / (values.length - 1) : width
  const pts = values.map((v, i) => [i * step, height - 3 - (v / max) * (height - 6)] as const)
  const line = pts.map(([x, y], i) => `${i ? "L" : "M"}${x.toFixed(1)},${y.toFixed(1)}`).join("")
  const last = pts[pts.length - 1]
  return (
    <svg width={width} height={height} role="img" aria-label={label} className="overflow-visible">
      <defs>
        <linearGradient id={id} x1="0" x2="0" y1="0" y2="1">
          <stop offset="0" stopColor="var(--chart-mark)" stopOpacity="0.16" />
          <stop offset="1" stopColor="var(--chart-mark)" stopOpacity="0" />
        </linearGradient>
      </defs>
      <path d={`${line}L${width},${height}L0,${height}Z`} fill={`url(#${id})`} />
      <path d={line} fill="none" stroke="var(--chart-mark)" strokeWidth={2} strokeLinejoin="round" strokeLinecap="round" />
      {last && <circle cx={last[0]} cy={last[1]} r={3} fill="var(--chart-mark)" stroke="var(--card)" strokeWidth={2} />}
    </svg>
  )
}

export interface DayRow { t: string; [sev: string]: number | string }

/** Stacked daily columns by severity (ordinal ramp), one y-axis, hover per day. */
export function SeverityColumns({ days, bucket = "day", height = 190 }: { days: DayRow[]; bucket?: "hour" | "day"; height?: number }) {
  const [hover, setHover] = useState<number | null>(null)
  const box = useRef<HTMLDivElement>(null)
  const [width, setWidth] = useState(640)
  useEffect(() => {
    const el = box.current
    if (!el) return
    const ro = new ResizeObserver(([e]) => setWidth(Math.max(240, Math.round(e.contentRect.width))))
    ro.observe(el)
    return () => ro.disconnect()
  }, [])
  const totals = days.map((d) => SEV_ORDER.reduce((a, s) => a + (Number(d[s]) || 0), 0))
  const max = Math.max(1, ...totals)
  const nice = niceMax(max)
  const W = width, H = height, padL = 32, padB = 22, padT = 8
  const plotW = W - padL, plotH = H - padB - padT
  const colW = plotW / days.length
  const barW = Math.max(2, Math.min(28, colW * 0.6))
  const every = Math.max(1, Math.ceil(days.length / Math.max(4, Math.floor(plotW / 56))))
  const tick = (iso: string) => bucket === "hour"
    ? new Date(iso).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" })
    : new Date(iso).toLocaleDateString(undefined, { day: "numeric", month: "short" })
  const full = (iso: string) => bucket === "hour"
    ? new Date(iso).toLocaleString(undefined, { weekday: "short", day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" })
    : new Date(iso).toLocaleDateString(undefined, { weekday: "short", day: "numeric", month: "short" })
  const ticks = [0, nice / 2, nice]
  return (
    <div ref={box} className="relative" onMouseLeave={() => setHover(null)}>
      <svg width={W} height={H} viewBox={`0 0 ${W} ${H}`} className="block" role="img" aria-label={`Alerts per ${bucket} by severity`}>
        {ticks.map((t) => {
          const y = padT + plotH - (t / nice) * plotH
          return (
            <g key={t}>
              <line x1={padL} x2={W} y1={y} y2={y} stroke="var(--chart-grid)" strokeWidth={1} />
              <text x={padL - 6} y={y + 3} textAnchor="end" className="fill-[var(--subtle)] text-[10px] tabular">{fmt(t)}</text>
            </g>
          )
        })}
        {days.map((d, i) => {
          const x = padL + i * colW + (colW - barW) / 2
          let y = padT + plotH
          const segs = [...SEV_ORDER].reverse().map((s) => {
            const v = Number(d[s]) || 0
            if (!v) return null
            const h = Math.max(1, (v / nice) * plotH)
            y -= h
            return <rect key={s} x={x} y={y} width={barW} height={Math.max(0, h - 2)} fill={SEV_FILL[s]} rx={1} />
          })
          return (
            <g key={d.t} onMouseEnter={() => setHover(i)} onFocus={() => setHover(i)} tabIndex={0} aria-label={`${full(d.t)}: ${totals[i]} alerts`}>
              <rect x={padL + i * colW} y={padT} width={colW} height={plotH} fill={hover === i ? "var(--chart-grid)" : "transparent"} opacity={0.5} />
              {segs}
              {(days.length - 1 - i) % every === 0 && (
                <text x={x + barW / 2} y={H - 6} textAnchor="middle" className="fill-[var(--subtle)] text-[10px]">
                  {tick(d.t)}
                </text>
              )}
            </g>
          )
        })}
      </svg>
      {hover !== null && days[hover] && (
        <Tooltip x={Math.min(W - 80, Math.max(80, padL + hover * colW + colW / 2))} y={padT + 4}>
          <p className="mb-1 font-medium">{full(days[hover].t)} · {fmt(totals[hover])}</p>
          {SEV_ORDER.map((s) => (Number(days[hover][s]) || 0) > 0 && (
            <p key={s} className="flex items-center gap-1.5"><span className="size-2 rounded-[2px]" style={{ background: SEV_FILL[s] }} /> {SEV_LABEL[s]} <span className="ml-auto tabular">{fmt(Number(days[hover][s]))}</span></p>
          ))}
        </Tooltip>
      )}
    </div>
  )
}

export function SeverityLegend() {
  return (
    <ul className="flex flex-wrap gap-x-3 gap-y-1 text-[11px] text-muted-foreground" aria-label="Severity legend">
      {SEV_ORDER.map((s) => <li key={s} className="flex items-center gap-1.5"><span className="size-2.5 rounded-[2px]" style={{ background: SEV_FILL[s] }} />{SEV_LABEL[s]}</li>)}
    </ul>
  )
}

/** Ranked horizontal bars, one colour; an optional highlighted share (e.g. high/critical). */
export function RankedBars({ rows, valueLabel, shareLabel }: {
  rows: { key: string; label: ReactNode; value: number; share?: number }[]; valueLabel: string; shareLabel?: string
}) {
  const max = Math.max(1, ...rows.map((r) => r.value))
  return (
    <ol className="flex flex-col gap-2">
      {rows.map((r) => (
        <li key={r.key} className="group grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-3 gap-y-1 text-xs" title={`${r.value} ${valueLabel}${r.share ? ` · ${r.share} ${shareLabel}` : ""}`}>
          <span className="min-w-0 truncate">{r.label}</span>
          <span className="tabular text-muted-foreground">{fmt(r.value)}</span>
          <span className="relative col-span-2 h-1.5 overflow-hidden rounded-full bg-[var(--chart-grid)]">
            <span className="absolute inset-y-0 left-0 rounded-full bg-[var(--chart-mark)] opacity-55" style={{ width: `${(r.value / max) * 100}%` }} />
            {!!r.share && <span className="absolute inset-y-0 left-0 rounded-full bg-[var(--sev-ramp-4)]" style={{ width: `${(r.share / max) * 100}%` }} />}
          </span>
        </li>
      ))}
    </ol>
  )
}

/** Funnel: each stage as a bar of its share of the first stage. */
export function Funnel({ stages }: { stages: { label: string; value: number }[] }) {
  const base = Math.max(1, stages[0]?.value ?? 1)
  return (
    <ol className="flex flex-col gap-2.5">
      {stages.map((s, i) => {
        const pct = (s.value / base) * 100
        return (
          <li key={s.label} className="grid grid-cols-[8.5rem_minmax(0,1fr)_4.5rem] items-center gap-3 text-xs">
            <span className="text-muted-foreground">{s.label}</span>
            <span className="h-5 rounded-[3px] bg-[var(--chart-grid)]">
              <span className="block h-full rounded-[3px] bg-[var(--chart-mark)]" style={{ width: `${Math.max(pct, s.value ? 1.5 : 0)}%`, opacity: 1 - i * 0.14 }} />
            </span>
            <span className="text-right"><span className="font-medium">{fmt(s.value)}</span> {i > 0 && <span className="text-subtle">{pct < 1 && s.value ? "<1" : Math.round(pct)}%</span>}</span>
          </li>
        )
      })}
    </ol>
  )
}

/** Tall segmented bar for a small part-to-whole (<= 6 parts), labelled below. */
export function SegmentedBar({ parts }: { parts: { key: string; label: string; value: number; color: string }[] }) {
  const total = parts.reduce((a, p) => a + p.value, 0)
  if (!total) return <div className="h-3 rounded-full bg-[var(--chart-grid)]" />
  return (
    <div>
      <div className="flex h-3 gap-[2px] overflow-hidden rounded-full">
        {parts.filter((p) => p.value).map((p) => <span key={p.key} title={`${p.label}: ${p.value}`} style={{ flex: p.value, background: p.color }} />)}
      </div>
      <ul className="mt-2 flex flex-wrap gap-x-3 gap-y-1 text-[11px] text-muted-foreground">
        {parts.map((p) => <li key={p.key} className="flex items-center gap-1.5"><span className="size-2 rounded-[2px]" style={{ background: p.color }} />{p.label} <span className="tabular text-foreground">{p.value}</span></li>)}
      </ul>
    </div>
  )
}

function niceMax(v: number): number {
  const p = Math.pow(10, Math.floor(Math.log10(v)))
  for (const m of [1, 2, 2.5, 5, 10]) if (m * p >= v) return m * p
  return 10 * p
}
