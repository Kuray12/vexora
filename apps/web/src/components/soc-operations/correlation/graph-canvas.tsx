"use client"

import { forceCollide, forceLink, forceManyBody, forceSimulation, forceX, forceY, type SimulationNodeDatum } from "d3-force"
import { Minus, Plus, RotateCcw } from "lucide-react"
import { useEffect, useMemo, useRef, useState, type PointerEvent, type WheelEvent } from "react"

import { Button } from "@/components/ui/button"
import type { GraphData, GraphEdge, GraphNode } from "@/lib/correlation"
import { cn } from "@/lib/utils"

type SimNode = GraphNode & SimulationNodeDatum
const SEV_CLASS: Record<string, string> = {
  critical: "text-sev-critical", high: "text-sev-high", medium: "text-sev-medium", low: "text-sev-low", informational: "text-sev-info",
}
const ENTITY_ABBR: Record<string, string> = { host: "H", user: "U", ip: "IP", domain: "D", url: "URL", process: "P", file_hash: "#" }

const LABEL_MAX = 28
const CHAR_W = 5.1 // ~px per character at 9px
const label = (s: string) => (s.length > LABEL_MAX ? `${s.slice(0, LABEL_MAX - 1)}…` : s)

/** Deterministic static layout (d3-force run to rest once per data set), spread wider than tall. */
function layout(data: GraphData): { nodes: SimNode[]; edges: (GraphEdge & { s: SimNode; t: SimNode })[] } {
  const nodes: SimNode[] = data.nodes.map((n) => ({ ...n }))
  const byId = new Map(nodes.map((n) => [n.id, n]))
  const links = data.edges.filter((e) => byId.has(e.source) && byId.has(e.target)).map((e) => ({ ...e }))
  const sim = forceSimulation(nodes)
    .force("link", forceLink<SimNode, (typeof links)[number] & { source: string | SimNode; target: string | SimNode }>(links)
      .id((d) => d.id).distance((l) => (l.kind === "observed" ? 120 : l.kind === "temporal" ? 150 : 140)).strength((l) => (l.kind === "observed" ? 0.5 : 0.1)))
    .force("charge", forceManyBody().strength((n) => ((n as SimNode).kind === "alert" ? -420 : -900)).distanceMax(700))
    // wide canvas: pull harder vertically than horizontally so the graph uses the width
    .force("x", forceX(0).strength(0.02))
    .force("y", forceY(0).strength(0.07))
    // room for the node and (roughly) half its label
    .force("collide", forceCollide<SimNode>((n) => Math.min(70, 18 + (label(n.label).length * CHAR_W) / 3)).iterations(2))
    .stop()
  for (let i = 0; i < 400; i++) sim.tick()
  return {
    nodes,
    edges: data.edges.filter((e) => byId.has(e.source) && byId.has(e.target)).map((e) => ({ ...e, s: byId.get(e.source)!, t: byId.get(e.target)! })),
  }
}

export function GraphCanvas({ data, selected, onSelect, showLabels }: {
  data: GraphData; selected: string | null; onSelect: (n: GraphNode | null) => void; showLabels: boolean
}) {
  const { nodes, edges } = useMemo(() => layout(data), [data])
  const [view, setView] = useState({ x: 0, y: 0, k: 1 })
  const [hover, setHover] = useState<string | null>(null)
  const drag = useRef<{ x: number; y: number; vx: number; vy: number } | null>(null)
  const focus = hover ?? selected
  const neighbours = useMemo(() => {
    if (!focus) return null
    const s = new Set([focus])
    for (const e of edges) { if (e.source === focus) s.add(e.target); if (e.target === focus) s.add(e.source) }
    return s
  }, [focus, edges])

  // Fit the graph's bounding box into the container's aspect ratio (no letterboxing).
  const box = useRef<HTMLDivElement>(null)
  const [aspect, setAspect] = useState(1.7)
  useEffect(() => {
    const el = box.current
    if (!el) return
    const ro = new ResizeObserver(([e]) => { if (e.contentRect.width && e.contentRect.height) setAspect(e.contentRect.width / e.contentRect.height) })
    ro.observe(el)
    return () => ro.disconnect()
  }, [])
  const xs = nodes.map((n) => n.x ?? 0), ys = nodes.map((n) => n.y ?? 0)
  const pad = 80
  let minX = Math.min(...xs, 0) - pad, minY = Math.min(...ys, 0) - pad
  let w = Math.max(...xs, 0) - minX + pad, h = Math.max(...ys, 0) - minY + pad
  if (w / h < aspect) { const nw = h * aspect; minX -= (nw - w) / 2; w = nw } else { const nh = w / aspect; minY -= (nh - h) / 2; h = nh }

  // Greedy label placement: important labels first, skip any that would overlap a placed label.
  const placed = useMemo(() => {
    const out = new Set<string>()
    if (!showLabels) return out
    const boxes: [number, number, number, number][] = []
    const rank = (n: SimNode) => (n.seed ? 0 : n.kind !== "alert" ? 1 : 2)
    for (const n of [...nodes].sort((a, b) => rank(a) - rank(b))) {
      const r = n.kind === "alert" ? 9 : 12
      const lw = label(n.label).length * CHAR_W, x = (n.x ?? 0) - lw / 2, y = (n.y ?? 0) + r + 2
      const b: [number, number, number, number] = [x - 2, y, x + lw + 2, y + 12]
      if (boxes.some((o) => b[0] < o[2] && b[2] > o[0] && b[1] < o[3] && b[3] > o[1])) continue
      boxes.push(b)
      out.add(n.id)
    }
    return out
  }, [nodes, showLabels])

  function onWheel(e: WheelEvent) { setView((v) => ({ ...v, k: Math.min(4, Math.max(0.3, v.k * (e.deltaY < 0 ? 1.1 : 0.9))) })) }
  function onDown(e: PointerEvent) {
    if ((e.target as Element).closest("[data-node]")) return
    drag.current = { x: e.clientX, y: e.clientY, vx: view.x, vy: view.y }
    ;(e.currentTarget as Element).setPointerCapture(e.pointerId)
  }
  function onMove(e: PointerEvent) {
    if (!drag.current) return
    const scale = w / ((e.currentTarget as SVGSVGElement).clientWidth || w) / view.k
    setView((v) => ({ ...v, x: drag.current!.vx + (e.clientX - drag.current!.x) * scale, y: drag.current!.vy + (e.clientY - drag.current!.y) * scale }))
  }
  const dim = (id: string) => neighbours !== null && !neighbours.has(id)

  return (
    <div className="relative" ref={box}>
      <div className="absolute top-2 right-2 z-10 flex gap-1">
        <Button size="icon-xs" variant="outline" aria-label="Zoom in" onClick={() => setView((v) => ({ ...v, k: Math.min(4, v.k * 1.25) }))}><Plus className="size-3" /></Button>
        <Button size="icon-xs" variant="outline" aria-label="Zoom out" onClick={() => setView((v) => ({ ...v, k: Math.max(0.3, v.k / 1.25) }))}><Minus className="size-3" /></Button>
        <Button size="icon-xs" variant="outline" aria-label="Reset view" onClick={() => setView({ x: 0, y: 0, k: 1 })}><RotateCcw className="size-3" /></Button>
      </div>
      <svg role="img" aria-label={`Attack graph: ${data.counts.alerts} alerts, ${data.counts.entities} entities`} data-testid="graph-canvas"
        viewBox={`${minX} ${minY} ${w} ${h}`} className="h-[620px] w-full cursor-grab touch-none rounded-md border bg-muted/20 active:cursor-grabbing"
        onWheel={onWheel} onPointerDown={onDown} onPointerMove={onMove} onPointerUp={() => { drag.current = null }} onClick={(e) => { if (!(e.target as Element).closest("[data-node]")) onSelect(null) }}>
        <defs>
          <marker id="arrow" viewBox="0 0 10 10" refX="22" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 0 L 10 5 L 0 10 z" className="fill-sev-medium" />
          </marker>
        </defs>
        <g transform={`translate(${view.x} ${view.y}) scale(${view.k})`}>
          {edges.map((e, i) => (
            <line key={i} x1={e.s.x} y1={e.s.y} x2={e.t.x} y2={e.t.y}
              className={cn(
                e.kind === "observed" && "stroke-border-strong",
                e.kind === "correlated" && "stroke-primary/50",
                e.kind === "temporal" && "stroke-sev-medium",
                (dim(e.source) || dim(e.target)) && "opacity-10",
              )}
              strokeWidth={e.kind === "correlated" ? Math.min(1 + (e.weight ?? 1) * 0.5, 4) : 1.2}
              strokeDasharray={e.kind === "correlated" ? "5 4" : e.kind === "temporal" ? "2 3" : undefined}
              markerEnd={e.kind === "temporal" ? "url(#arrow)" : undefined}>
              <title>{e.kind}{e.weight ? ` · ${e.weight} shared alert(s)` : ""}{e.gap_seconds !== undefined ? ` · ${Math.round(e.gap_seconds / 60)} min later` : ""}</title>
            </line>
          ))}
          {(focus ? [...nodes.filter((n) => n.id !== focus), ...nodes.filter((n) => n.id === focus)] : nodes).map((n) => {
            const isAlert = n.kind === "alert"
            const r = isAlert ? 9 : 12
            return (
              <g key={n.id} data-node transform={`translate(${n.x} ${n.y})`} className={cn("cursor-pointer outline-none focus-visible:[&>circle]:stroke-foreground focus-visible:[&>rect]:stroke-foreground", dim(n.id) && "opacity-25")}
                onMouseEnter={() => setHover(n.id)} onMouseLeave={() => setHover(null)} onClick={() => onSelect(n)}
                role="button" aria-label={`${n.kind} ${n.label}`} tabIndex={0} onKeyDown={(e) => { if (e.key === "Enter") onSelect(n) }}>
                {isAlert ? (
                  <rect x={-r} y={-r} width={r * 2} height={r * 2} rx={3}
                    className={cn("fill-current stroke-background", SEV_CLASS[n.severity ?? ""] ?? "text-sev-info", selected === n.id && "stroke-foreground")} strokeWidth={selected === n.id || n.seed ? 3 : 1.5} />
                ) : (
                  <circle r={r} className={cn("fill-card stroke-primary", selected === n.id && "stroke-foreground")} strokeWidth={selected === n.id || n.seed ? 3 : 1.5} />
                )}
                {!isAlert && <text textAnchor="middle" dy="0.35em" className="pointer-events-none fill-foreground font-mono text-[8px] font-semibold">{ENTITY_ABBR[n.kind] ?? "?"}</text>}
                {(placed.has(n.id) || n.seed || hover === n.id || selected === n.id) && (
                  <text y={r + 11} textAnchor="middle" paintOrder="stroke" strokeWidth={3} strokeLinejoin="round"
                    className={cn("pointer-events-none stroke-background text-[9px]", hover === n.id || selected === n.id || n.seed ? "fill-foreground font-medium" : "fill-muted-foreground")}>
                    {hover === n.id || selected === n.id ? n.label : label(n.label)}
                  </text>
                )}
                <title>{n.kind}: {n.label}</title>
              </g>
            )
          })}
        </g>
      </svg>
    </div>
  )
}

export function GraphLegend() {
  return (
    <ul className="flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-muted-foreground" aria-label="Legend">
      <li className="flex items-center gap-1.5"><span className="inline-block size-2.5 rounded-[2px] bg-sev-high" /> Alert (colour = severity)</li>
      <li className="flex items-center gap-1.5"><span className="inline-block size-3 rounded-full border-2 border-primary" /> Entity (H host, U user, IP, D domain, P process, # hash)</li>
      <li className="flex items-center gap-1.5"><svg width="22" height="6"><line x1="0" y1="3" x2="22" y2="3" className="stroke-border-strong" strokeWidth="1.5" /></svg> Observed: field of the alert</li>
      <li className="flex items-center gap-1.5"><svg width="22" height="6"><line x1="0" y1="3" x2="22" y2="3" className="stroke-primary/60" strokeWidth="2" strokeDasharray="5 4" /></svg> Correlated: in the same alert(s)</li>
      <li className="flex items-center gap-1.5"><svg width="22" height="6"><line x1="0" y1="3" x2="22" y2="3" className="stroke-sev-medium" strokeWidth="1.5" strokeDasharray="2 3" /></svg> Temporal: next alert on the same entity</li>
    </ul>
  )
}
