import { expect, test } from "@playwright/test"

import { ADMIN, login, requireAdmin } from "./helpers"

// Read-only on purpose: this instance may hold real customer alerts, so the
// E2E never changes an alert's status (covered by backend tests with fixtures).
test.beforeAll(() => requireAdmin())

test("alerts queue: stats, status filter, saved views and investigation rail", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 })
  await login(page, ADMIN.email, ADMIN.password)
  await page.goto("/alerts")
  const stats = page.getByTestId("alert-stats")
  for (const label of ["Total", "Critical", "High", "Unresolved"]) await expect(stats.getByText(label, { exact: true })).toBeVisible()

  const statusFilter = page.getByRole("group", { name: "Status filter" })
  for (const s of ["All statuses", "New", "Investigating", "Triaged", "Resolved", "False Positive"]) {
    await expect(statusFilter.getByRole("button", { name: s, exact: true })).toBeVisible()
  }
  await statusFilter.getByRole("button", { name: "False Positive", exact: true }).click()
  await expect(statusFilter.getByRole("button", { name: "False Positive", exact: true })).toHaveAttribute("aria-pressed", "true")
  await statusFilter.getByRole("button", { name: "All statuses" }).click()

  // Saved view round-trip (per-browser convenience).
  await page.getByRole("group", { name: "Severity filter" }).getByRole("button", { name: "High", exact: true }).click()
  await page.getByRole("button", { name: "Save current view" }).click()
  await page.getByLabel("View name").fill("E2E high")
  await page.getByRole("button", { name: "Save", exact: true }).click()
  await page.getByRole("group", { name: "Severity filter" }).getByRole("button", { name: "All severities" }).click()
  await page.getByRole("button", { name: "E2E high", exact: true }).click()
  await expect(page.getByRole("group", { name: "Severity filter" }).getByRole("button", { name: "High", exact: true })).toHaveAttribute("aria-pressed", "true")
  await page.getByRole("button", { name: "Delete view E2E high" }).click()
  await page.getByRole("group", { name: "Severity filter" }).getByRole("button", { name: "All severities" }).click()

  const rows = page.getByTestId("alert-list").locator("li")
  if ((await rows.count()) === 0) {
    await expect(page.getByText("Select an alert to investigate")).toBeVisible()
    return
  }
  await rows.first().locator("button").last().click()
  const rail = page.getByTestId("alert-rail")
  await expect(rail).toBeVisible()
  for (const h of ["Status", "Assessment", "Related entities", "Recommended actions"]) {
    await expect(rail.getByRole("heading", { name: h, exact: true })).toBeVisible()
  }
  await rail.getByRole("button", { name: "Close investigation panel" }).click()
  await expect(page.getByText("Select an alert to investigate")).toBeVisible()
})
