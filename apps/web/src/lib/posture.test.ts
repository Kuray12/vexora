import { describe, expect, it } from "vitest"

import { postureScore } from "./posture"

const SOURCE = {
  name: "SIEM", kind: "siem", kind_label: "SIEM", vendor: "wazuh", enabled: true,
  health: "ok", last_success_at: null, last_error: null, stale: false,
}

describe("postureScore", () => {
  it("gives no score while no data source is connected", () => {
    expect(postureScore({})).toEqual({ score: null, grade: "No data", factors: [] })
    const disabled = { ...SOURCE, enabled: false }
    expect(postureScore({ integrations: { connectors: [disabled] } }).score).toBeNull()
  })

  it("is 100 with a data source and nothing open", () => {
    expect(postureScore({ integrations: { connectors: [SOURCE] } })).toEqual({ score: 100, grade: "Excellent", factors: [] })
  })

  it("deducts capped points per open problem and lists them", () => {
    const p = postureScore({
      integrations: { connectors: [SOURCE] },
      incidents: { open: 5, open_by_priority: { P1: 4, P2: 1 }, unassigned: 0, opened: 5, closed: 0 },
      alert_workflow: { by_status: {}, open_high_or_critical: 50 },
    })
    // P1: min(45, 60) + P2: 5 + alerts: min(20, 50) = 70
    expect(p.score).toBe(30)
    expect(p.grade).toBe("At risk")
    expect(p.factors.map((f) => f.points)).toEqual([45, 5, 20])
  })
})
