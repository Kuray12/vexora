import { describe, expect, it } from "vitest"

import { duration } from "./incidents"

describe("duration", () => {
  it("formats seconds as the two largest units", () => {
    expect(duration(null)).toBe("—")
    expect(duration(59)).toBe("0m")
    expect(duration(5 * 60)).toBe("5m")
    expect(duration(2 * 3600 + 7 * 60)).toBe("2h 7m")
    expect(duration(3 * 86400 + 4 * 3600 + 59)).toBe("3d 4h")
  })
})
