import { describe, expect, it } from "vitest"

import { groupConnectionOptions, type VendorSpec } from "./integrations"

const spec = (vendor: string, product: string, method = ""): VendorSpec => ({
  vendor, product, method, method_note: method ? `note for ${method}` : "",
  label: `${vendor} ${product}`, description: "", endpoint: true, fields: [], setup: [],
  validation: "", kind: "network", category: "", capabilities: [], ingests_alerts: false,
})

describe("groupConnectionOptions", () => {
  it("puts the connection methods of a vendor on one card, in catalogue order", () => {
    const groups = groupConnectionOptions([
      spec("fortinet", "fortigate", "REST API"),
      spec("paloalto", "pan-os", "XML API"),
      spec("fortinet", "fortigate-syslog", "Syslog + blocklist feed"),
    ])
    expect(groups.map((g) => g.map((s) => s.product))).toEqual([
      ["fortigate", "fortigate-syslog"],
      ["pan-os"],
    ])
  })

  it("keeps products without a method on their own card", () => {
    const groups = groupConnectionOptions([spec("microsoft", "entra"), spec("microsoft", "defender")])
    expect(groups).toHaveLength(2)
  })
})
