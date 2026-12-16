import { describe, expect, it } from "vitest"

import { safeHref } from "./safe-href"

describe("safeHref", () => {
  it("keeps absolute http(s) URLs", () => {
    expect(safeHref("https://attack.mitre.org/groups/G0016/")).toBe("https://attack.mitre.org/groups/G0016/")
    expect(safeHref("http://example.com/a?b=1")).toBe("http://example.com/a?b=1")
  })

  it("drops script, data and other schemes", () => {
    for (const bad of ["javascript:alert(1)", " JaVaScRiPt:alert(1)", "data:text/html,<script>1</script>", "vbscript:x", "file:///etc/passwd", "ftp://x/y"]) {
      expect(safeHref(bad)).toBeUndefined()
    }
  })

  it("drops relative, empty and malformed values", () => {
    for (const bad of ["/admin", "//evil.example/x", "", "   ", null, undefined, "not a url"]) {
      expect(safeHref(bad as string | null | undefined)).toBeUndefined()
    }
  })
})
