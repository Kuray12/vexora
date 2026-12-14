import { describe, expect, it } from "vitest"

import { virusTotalVerdict } from "./intel"

describe("virusTotalVerdict", () => {
  it("reads engine counts conservatively", () => {
    expect(virusTotalVerdict({ found: false, malicious: null, suspicious: null })).toBe("unknown")
    expect(virusTotalVerdict({ found: true, malicious: 1, suspicious: 0 })).toBe("malicious")
    expect(virusTotalVerdict({ found: true, malicious: 0, suspicious: 2 })).toBe("suspicious")
    expect(virusTotalVerdict({ found: true, malicious: 0, suspicious: 0 })).toBe("clean")
  })
})
