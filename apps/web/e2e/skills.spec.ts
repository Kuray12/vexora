import { expect, test } from "@playwright/test"

import { ADMIN, login, requireAdmin } from "./helpers"

// Read-only: nothing is installed, enabled or run.
test.beforeAll(() => requireAdmin())

test("skill marketplace shows reviewed VEXORA skills and the tool allowlist", async ({ page }) => {
  await login(page, ADMIN.email, ADMIN.password)
  const nav = page.getByRole("navigation", { name: "Main navigation" })
  await nav.getByRole("link", { name: "AI Settings" }).click()
  await page.getByRole("tab", { name: "Skill Marketplace" }).click()
  await expect(page.getByRole("heading", { name: "Skill Marketplace", exact: true })).toBeVisible()
  const catalog = page.getByTestId("catalog")
  for (const name of ["Indicator triage", "Host exposure review", "Account activity review", "SIEM sweep for a value"]) {
    await expect(catalog.getByText(name)).toBeVisible()
  }
  // curated skills, filterable by category and search (read-only check)
  await page.getByLabel("Category").selectOption("Threat hunting")
  await expect(catalog.getByText("building-a-threat-hunt-hypothesis")).toBeVisible()
  await expect(catalog.getByText("Indicator triage")).toHaveCount(0)
  await catalog.getByRole("button", { name: "Details" }).first().click()
  await expect(page.getByRole("dialog").getByTestId("community-provenance")).toContainText("Works with any configured AI provider")
  await page.keyboard.press("Escape")
  await page.getByLabel("Category").selectOption("")
  await page.getByLabel("Search skills").fill("kerberoasting")
  await expect(catalog.getByText("detecting-kerberoasting-attacks")).toBeVisible()
  await page.getByLabel("Search skills").fill("")
  await page.getByLabel("Category").selectOption("VEXORA tool skills")
  await catalog.getByRole("button", { name: "Details" }).first().click()
  const dialog = page.getByRole("dialog")
  await expect(dialog.getByTestId("skill-review")).toContainText("Passed the security review")
  await expect(dialog.getByTestId("skill-review")).toContainText("Permissions it uses")
  await page.keyboard.press("Escape")

  await nav.getByRole("link", { name: "AI Settings" }).click()
  await page.getByRole("tab", { name: "AI Skills" }).click()
  await expect(page.getByRole("heading", { name: "AI Skills", exact: true })).toBeVisible()
  await expect(page.getByText("Recent runs")).toBeVisible()
})
