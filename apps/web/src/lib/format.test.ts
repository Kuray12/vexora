import { describe, expect, it } from "vitest"

import { describeUserAgent, formatDateTime, formatRelative, initials } from "./format"

describe("format", () => {
  it("formatDateTime shows a dash for missing or invalid input", () => {
    expect(formatDateTime(null)).toBe("—")
    expect(formatDateTime(undefined)).toBe("—")
    expect(formatDateTime("not a date")).toBe("—")
    expect(formatDateTime("2026-12-08T06:00:00Z")).toMatch(/2026/)
  })

  it("formatRelative picks the right unit", () => {
    const now = Date.parse("2026-12-08T12:00:00Z")
    expect(formatRelative(null, now)).toBe("never")
    // the viewer's locale decides the wording, so compare with Intl in the same locale
    const rtf = new Intl.RelativeTimeFormat(undefined, { numeric: "auto" })
    expect(formatRelative("2026-12-08T11:59:30Z", now)).toBe(rtf.format(-30, "second"))
    expect(formatRelative("2026-12-08T11:55:00Z", now)).toBe(rtf.format(-5, "minute"))
    expect(formatRelative("2026-12-08T09:00:00Z", now)).toBe(rtf.format(-3, "hour"))
    expect(formatRelative("2026-12-05T12:00:00Z", now)).toBe(rtf.format(-3, "day"))
    expect(formatRelative("2026-12-08T12:10:00Z", now)).toBe(rtf.format(10, "minute"))
  })

  it("initials uses at most two words", () => {
    expect(initials("ada  lovelace byron")).toBe("AL")
    expect(initials("Sam")).toBe("S")
    expect(initials("   ")).toBe("")
  })

  it("describeUserAgent recognises common browsers", () => {
    expect(describeUserAgent(null)).toBe("Unknown client")
    expect(
      describeUserAgent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36 Edg/131.0"),
    ).toBe("Edge on Windows")
    expect(
      describeUserAgent("Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15"),
    ).toBe("Safari on macOS")
    expect(describeUserAgent("Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0")).toBe("Firefox on Linux")
    expect(describeUserAgent("curl/8.5.0")).toBe("curl/8.5.0")
  })
})
