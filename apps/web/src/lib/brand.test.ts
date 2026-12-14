import { describe, expect, it } from "vitest"

import { httpTone, registeredAgo } from "./brand"

describe("brand helpers", () => {
  it("flags recently registered domains", () => {
    const now = Date.parse("2026-12-14T12:00:00Z")
    expect(registeredAgo("2026-12-11T08:00:00Z", now)).toEqual({ label: "3 days ago", recent: true })
    expect(registeredAgo("2026-12-14T08:00:00Z", now).label).toBe("today")
    expect(registeredAgo("2026-06-01T00:00:00Z", now)).toEqual({ label: "6 months ago", recent: false })
    expect(registeredAgo("2020-01-01T00:00:00Z", now).label).toBe("6 years ago")
  })
  it("colours status codes by what they mean for a lookalike", () => {
    expect(httpTone(200)).toContain("critical")
    expect(httpTone(301)).toContain("info")
    expect(httpTone(404)).toContain("muted")
    expect(httpTone(null)).toBe("")
  })
})
