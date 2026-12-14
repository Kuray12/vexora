import { describe, expect, it } from "vitest"

import { safeNext } from "./login-flow"

const ORIGIN = "https://vexora.example.com"

describe("safeNext (open-redirect guard)", () => {
  it("keeps same-origin paths with query and hash", () => {
    expect(safeNext("/alerts?status=new#top", ORIGIN)).toBe("/alerts?status=new#top")
  })

  it.each([
    [null],
    [""],
    ["https://evil.example/"],
    ["//evil.example/path"],
    ["/\\evil.example"],
    ["javascript:alert(1)"],
  ])("falls back to the dashboard for %s", (next) => {
    expect(safeNext(next, ORIGIN)).toBe("/dashboard")
  })
})
