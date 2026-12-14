import { expect, test } from "@playwright/test"

import { ADMIN, login, requireAdmin } from "./helpers"

// Read-only: shows version, updater and policy; never installs or saves anything.
test.beforeAll(() => requireAdmin())

test("system & updates page shows the version, updater and support bundle", async ({ page }) => {
  await login(page, ADMIN.email, ADMIN.password)
  await page.getByRole("navigation", { name: "Main navigation" }).getByRole("link", { name: "System & Updates" }).click()
  await expect(page.getByRole("heading", { name: "System & Updates", exact: true })).toBeVisible()
  await expect(page.getByTestId("version-panel")).toContainText(/Running \d+\.\d+\.\d+|Running dev/)
  await expect(page.getByTestId("updater-status")).toBeVisible()
  await expect(page.getByTestId("update-policy").getByRole("button", { name: "Save policy" })).toBeDisabled()
  await expect(page.getByRole("link", { name: "Download support bundle" })).toBeVisible()
  // the footer no longer shows the version (it is on this page); it credits Clarus-IT
  await expect(page.getByRole("contentinfo")).not.toContainText(/VEXORA AI-CARES CIT v/)
  await expect(page.getByRole("contentinfo").getByRole("link", { name: "Clarus-IT" })).toHaveAttribute("href", "https://clarus-it.co.id/")
})
