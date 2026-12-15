import { describe, expect, it } from "vitest"

import { duration, groupActions, stageDurations, type ResponseActionRow } from "./incidents"

describe("duration", () => {
  it("formats seconds as the two largest units", () => {
    expect(duration(null)).toBe("—")
    expect(duration(59)).toBe("0m")
    expect(duration(5 * 60)).toBe("5m")
    expect(duration(2 * 3600 + 7 * 60)).toBe("2h 7m")
    expect(duration(3 * 86400 + 4 * 3600 + 59)).toBe("3d 4h")
  })
})

const row = (id: string, capability: string, target: string, status: string, created_at: string): ResponseActionRow => ({
  id, capability, target, connector: "FortiGate", status, reason: "r", requested_by: "x", created_at,
  reviewed_by: null, reviewed_at: null, review_note: null, executed_by: null, executed_at: null, error: null, plan_sha256: "a".repeat(64),
})

describe("groupActions", () => {
  it("folds repeated attempts of one action into a group, newest first", () => {
    const g = groupActions([
      row("1", "network.block_ip", "1.2.3.4", "succeeded", "2026-12-01T00:00:00Z"),
      row("2", "network.unblock_ip", "1.2.3.4", "failed", "2026-12-02T00:00:00Z"),
      row("3", "network.unblock_ip", "1.2.3.4", "failed", "2026-12-03T00:00:00Z"),
      row("4", "network.unblock_ip", "5.6.7.8", "succeeded", "2026-12-02T12:00:00Z"),
    ])
    expect(g.map((x) => [x.capability, x.target, x.attempts.length, x.failed, x.latest.id])).toEqual([
      ["network.unblock_ip", "1.2.3.4", 2, 2, "3"],
      ["network.unblock_ip", "5.6.7.8", 1, 0, "4"],
      ["network.block_ip", "1.2.3.4", 1, 0, "1"],
    ])
  })
})

describe("stageDurations", () => {
  it("measures each stage until the next recorded one", () => {
    const d = stageDurations([
      { stage: "new", at: "2026-12-01T00:00:00Z" },
      { stage: "acknowledged", at: "2026-12-01T02:00:00Z" },
      { stage: "containment", at: null },
      { stage: "closed", at: "2026-12-01T03:00:00Z" },
    ], Date.parse("2026-12-01T03:00:00Z"))
    expect(d.map((x) => [x.stage, x.seconds])).toEqual([["new", 7200], ["acknowledged", 3600], ["closed", 0]])
  })
})
