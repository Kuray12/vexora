import { expect, test } from "@playwright/test"

import { ADMIN, adminApi, completePasswordChange, createUser, login, requireAdmin, uid } from "./helpers"

// Creates test-fixture incidents only (no real alerts linked).
test.beforeAll(() => requireAdmin())

test("incident lifecycle: raise, escalate, tasks, close", async ({ page }) => {
  await login(page, ADMIN.email, ADMIN.password)
  await page.getByRole("navigation", { name: "Main navigation" }).getByRole("link", { name: "Incidents" }).click()
  await expect(page.getByRole("heading", { name: "Incidents", exact: true })).toBeVisible()

  const title = `E2E TEST FIXTURE incident ${uid()}`
  await page.getByRole("button", { name: "Raise incident" }).click()
  const d = page.getByRole("dialog")
  await d.getByLabel("Title").fill(title)
  await d.getByLabel("Category").selectOption("phishing")
  await d.getByRole("button", { name: "Raise incident" }).click()
  await expect(page).toHaveURL(/\/incidents\/[0-9a-f-]+$/)
  await expect(page.getByRole("heading", { name: title })).toBeVisible()

  await page.getByRole("button", { name: "Escalate" }).click()
  await page.getByRole("dialog").getByLabel("Escalation reason").fill("E2E: needs L2 review")
  await page.getByRole("dialog").getByRole("button", { name: "Escalate" }).click()
  await expect(page.getByText("Escalated: L2")).toBeVisible()

  const lifecycle = page.getByTestId("lifecycle")
  await lifecycle.getByRole("button", { name: "Move here" }).first().click() // → acknowledged
  await expect(lifecycle.getByRole("listitem").nth(1)).toHaveAttribute("aria-current", "step")

  await page.getByLabel("New task").fill("E2E: reset the user's password")
  await page.getByRole("button", { name: "Add task" }).click()
  await expect(page.getByTestId("tasks")).toContainText("E2E: reset the user's password")

  await page.getByRole("button", { name: "Close incident" }).click()
  await page.getByRole("dialog").getByRole("radio", { name: "Resolved" }).click()
  await page.getByRole("dialog").getByRole("button", { name: "Close incident" }).click()
  await expect(page.getByRole("dialog").getByRole("alert")).toContainText("still open")
  await page.getByRole("dialog").getByRole("button", { name: "Cancel" }).click()

  await page.getByTestId("tasks").getByRole("button", { name: "Done" }).click()
  await page.getByRole("button", { name: "Close incident" }).click()
  await page.getByRole("dialog").getByRole("radio", { name: "Resolved" }).click()
  await page.getByRole("dialog").getByLabel("Lessons learned").fill("E2E: fixture only")
  await page.getByRole("dialog").getByRole("button", { name: "Close incident" }).click()
  await expect(page.getByText("Closed", { exact: true }).first()).toBeVisible()
  await expect(page.getByRole("link", { name: "Handover" })).toHaveAttribute("href", /\/handover\?format=md$/)
})

test("L1 can raise and escalate but not run an incident", async ({ page, baseURL }) => {
  const api = await adminApi(baseURL!)
  const l1 = await createUser(api, ["soc_analyst_l1"])
  await api.dispose()
  await login(page, l1.username, l1.password)
  await completePasswordChange(page, l1.password)
  await page.goto("/incidents")
  await page.getByRole("button", { name: "Raise incident" }).click()
  await page.getByRole("dialog").getByLabel("Title").fill(`E2E TEST FIXTURE L1 ${uid()}`)
  await page.getByRole("dialog").getByRole("button", { name: "Raise incident" }).click()
  await expect(page).toHaveURL(/\/incidents\/[0-9a-f-]+$/)
  await expect(page.getByRole("button", { name: "Escalate" })).toBeVisible()
  await expect(page.getByRole("button", { name: "Close incident" })).toHaveCount(0)
  await expect(page.getByTestId("lifecycle").getByRole("button", { name: "Move here" })).toHaveCount(0)
})
