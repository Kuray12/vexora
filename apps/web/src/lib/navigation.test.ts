import { describe, expect, it } from "vitest"

import { findNavItem, NAVIGATION, visibleNavigation } from "./navigation"

describe("navigation", () => {
  it("shows only items the user has a permission for and drops empty groups", () => {
    const groups = visibleNavigation(new Set(["users.read"]))
    const items = groups.flatMap((g) => g.items)
    expect(items.map((i) => i.href)).toEqual(["/admin/users"])
    expect(visibleNavigation(new Set())).toEqual([])
  })

  it("every item has a unique href and at least one permission", () => {
    const items = NAVIGATION.flatMap((g) => g.items)
    expect(new Set(items.map((i) => i.href)).size).toBe(items.length)
    for (const i of items) expect(i.anyOf.length).toBeGreaterThan(0)
  })

  it("finds the item for nested paths but not for prefixes of other words", () => {
    expect(findNavItem("/admin/sso")?.item.label).toBe("Single Sign-On")
    expect(findNavItem("/admin/roles/123")?.item.href).toBe("/admin/roles")
    expect(findNavItem("/admin/rolesX")).toBeUndefined()
  })
})
