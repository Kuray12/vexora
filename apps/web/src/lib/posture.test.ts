import { describe, expect, it } from "vitest"

import { postureScore } from "./posture"

describe("postureScore", () => {
  it("is 100 with nothing open", () => {
    expect(postureScore({})).toEqual({ score: 100, grade: "Excellent", factors: [] })
  })

  it("deducts capped points per open problem and lists them", () => {
    const p = postureScore({
      incidents: { open: 5, open_by_priority: { P1: 4, P2: 1 }, unassigned: 0, opened: 5, closed: 0 },
      alert_workflow: { by_status: {}, open_high_or_critical: 50 },
    })
    // P1: min(45, 60) + P2: 5 + alerts: min(20, 50) = 70
    expect(p.score).toBe(30)
    expect(p.grade).toBe("At risk")
    expect(p.factors.map((f) => f.points)).toEqual([45, 5, 20])
  })
})
