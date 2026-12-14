import { describe, expect, it } from "vitest"

import type { GraphData, GraphNode } from "./correlation"
import { groupByRule, type GroupNode } from "./graph-transform"

const alert = (id: string, rule: string, severity: string, time: string, seed = false): GraphNode => ({
  id, kind: "alert", ref: id, label: rule, seed, severity, time, rule_id: rule,
})

describe("groupByRule", () => {
  it("merges alerts of one rule, keeps the worst severity and latest time, and remaps edges", () => {
    const data = {
      seed: { kind: "alert", label: "a1" },
      window: { start: null, end: null },
      nodes: [
        alert("a1", "r1", "low", "2026-12-01T00:00:00Z", true),
        alert("a2", "r1", "high", "2026-12-02T00:00:00Z"),
        alert("a3", "r2", "medium", "2026-12-01T00:00:00Z"),
        { id: "ip:1", kind: "ip", ref: "10.0.0.1", label: "10.0.0.1", seed: false },
      ],
      edges: [
        { source: "a1", target: "ip:1", kind: "observed", evidence: ["e1"] },
        { source: "a2", target: "ip:1", kind: "observed", evidence: ["e2", "e1"] },
        { source: "a1", target: "a2", kind: "temporal", evidence: [] },
        { source: "a3", target: "ip:1", kind: "observed", evidence: ["e3"], weight: 2 },
      ],
    } as unknown as GraphData

    const out = groupByRule(data)
    const g1: GroupNode = out.nodes.find((n) => n.id === "g:r1")!
    expect(g1.label).toBe("r1 ×2")
    expect(g1.severity).toBe("high")
    expect(g1.time).toBe("2026-12-02T00:00:00Z")
    expect(g1.seed).toBe(true)
    expect(g1.members?.map((m) => m.id)).toEqual(["a1", "a2"])
    expect(out.nodes.find((n) => n.id === "g:r2")?.label).toBe("r2")
    expect(out.nodes).toHaveLength(3)

    // the temporal edge inside the group disappears; duplicate edges merge their weight and evidence
    expect(out.edges).toHaveLength(2)
    const e = out.edges.find((x) => x.source === "g:r1")!
    expect(e.weight).toBe(2)
    expect(e.evidence).toEqual(["e1", "e2"])
    expect(out.edges.find((x) => x.source === "g:r2")?.weight).toBe(2)
  })
})
