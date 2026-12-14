import type { GraphData, GraphEdge, GraphNode } from "@/lib/correlation"

const SEV_RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, informational: 4 }

export type GroupNode = GraphNode & { members?: { id: string; time?: string; severity?: string; status?: string }[] }

/**
 * Collapse alerts with the same rule into one node (display only). Edges are
 * remapped to the group and de-duplicated; evidence lists are merged.
 */
export function groupByRule(data: GraphData): GraphData & { nodes: GroupNode[] } {
  const groupOf = new Map<string, string>()
  const groups = new Map<string, GroupNode>()
  const nodes: GroupNode[] = []
  for (const n of data.nodes) {
    if (n.kind !== "alert") { nodes.push(n); continue }
    const key = `g:${n.rule_id ?? n.label}`
    groupOf.set(n.id, key)
    const g = groups.get(key)
    const member = { id: n.ref, time: n.time, severity: n.severity, status: n.status }
    if (!g) {
      const created: GroupNode = { ...n, id: key, members: [member], seed: n.seed }
      groups.set(key, created)
      nodes.push(created)
    } else {
      g.members!.push(member)
      g.seed = g.seed || n.seed
      if ((SEV_RANK[n.severity ?? ""] ?? 9) < (SEV_RANK[g.severity ?? ""] ?? 9)) g.severity = n.severity
      if ((n.time ?? "") > (g.time ?? "")) g.time = n.time
    }
  }
  for (const g of groups.values()) {
    if (g.members!.length > 1) g.label = `${g.label} ×${g.members!.length}`
  }
  const edges = new Map<string, GraphEdge>()
  for (const e of data.edges) {
    const s = groupOf.get(e.source) ?? e.source
    const t = groupOf.get(e.target) ?? e.target
    if (s === t) continue // temporal edge inside one rule group
    const k = `${e.kind}|${s}|${t}`
    const prev = edges.get(k)
    if (prev) {
      prev.weight = (prev.weight ?? 1) + (e.weight ?? 1)
      prev.evidence = [...new Set([...prev.evidence, ...e.evidence])].slice(0, 50)
    } else {
      edges.set(k, { ...e, source: s, target: t, weight: e.weight ?? 1 })
    }
  }
  return { ...data, nodes, edges: [...edges.values()] }
}
