import { expect, test } from "@playwright/test"

import { ADMIN, login, requireAdmin } from "./helpers"

// Read-only: no question is sent (the instance has a real, billed AI provider).
test.beforeAll(() => requireAdmin())

test("copilot page lists the tools the user may use", async ({ page }) => {
  await login(page, ADMIN.email, ADMIN.password)
  await page.getByRole("navigation", { name: "Main navigation" }).getByRole("link", { name: "AI Copilot" }).click()
  await expect(page.getByRole("heading", { name: "AI Copilot", exact: true })).toBeVisible()
  await page.getByText(/tools available to you/).click()
  for (const t of ["ti.lookup", "alerts.overview", "incidents.open", "response.pending"]) {
    await expect(page.getByText(t, { exact: true })).toBeVisible()
  }
  await expect(page.getByRole("button", { name: "Send" })).toBeDisabled()
})

test("quick copilot opens from any page with Ctrl+J (no question sent)", async ({ page }) => {
  await login(page, ADMIN.email, ADMIN.password)
  await page.goto("/incidents")
  await expect(page.getByTestId("ask-copilot")).toBeVisible()
  await page.keyboard.press("Control+j")
  const panel = page.getByTestId("quick-copilot")
  await expect(panel).toContainText("Saved in AI Copilot")
  await expect(panel.getByRole("button", { name: "Send question" })).toBeDisabled()
  await page.keyboard.press("Escape")
  await page.getByTestId("ask-copilot").click()
  await expect(panel).toBeVisible()
  await page.goto("/ai/copilot")
  await expect(page.getByTestId("ask-copilot")).toHaveCount(0)  // the full page has its own chat
})
