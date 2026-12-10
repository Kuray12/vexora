import { expect, test } from "@playwright/test"

import { ADMIN, adminApi, completePasswordChange, createUser, login, requireAdmin, uid } from "./helpers"

// This instance may hold real alerts and an active, billed AI provider: the E2E
// never links real alerts and never triggers AI analysis or copilot questions
// (covered by backend tests with a scripted provider).
test.beforeAll(() => requireAdmin())

test("investigation lifecycle: create, note, conclude, close", async ({ page }) => {
  await login(page, ADMIN.email, ADMIN.password)
  await page.getByRole("navigation", { name: "Main navigation" }).getByRole("link", { name: "Case Management" }).click()
  await expect(page.getByRole("heading", { name: "Case Management", exact: true })).toBeVisible()

  const title = `E2E TEST FIXTURE ${uid()}`
  await page.getByRole("button", { name: "New case" }).click()
  await page.getByRole("dialog").getByLabel("Title").fill(title)
  await page.getByRole("dialog").getByRole("button", { name: "Create investigation" }).click()
  await expect(page).toHaveURL(/\/investigations\/[0-9a-f-]+$/)
  await expect(page.getByRole("heading", { name: title })).toBeVisible()
  await expect(page.getByText("Link alerts first; the analysis only uses ingested evidence.")).toBeVisible()
  await expect(page.getByRole("button", { name: "Run AI analysis" })).toBeDisabled()

  await page.getByLabel("Add a note").fill("E2E note: nothing to see")
  await page.getByRole("button", { name: "Add note" }).click()
  await expect(page.getByTestId("activity")).toContainText("E2E note: nothing to see")
  await expect(page.getByText("In progress", { exact: true }).first()).toBeVisible()

  // the analyst decision buttons open the conclude dialog with that verdict selected
  await page.getByTestId("decision").getByRole("button", { name: "Benign" }).click()
  const dialog = page.getByRole("dialog")
  await expect(dialog.getByRole("radio", { name: "Benign" })).toHaveAttribute("aria-checked", "true")
  await dialog.getByLabel("Conclusion").fill("E2E test fixture, no real activity involved.")
  await dialog.getByRole("button", { name: "Conclude" }).click()
  await expect(page.getByTestId("conclusion")).toContainText("E2E test fixture")
  await page.getByRole("button", { name: "Close", exact: true }).click()
  await expect(page.getByText("Closed", { exact: true }).first()).toBeVisible()
  await expect(page.getByLabel("Add a note")).toHaveCount(0)  // closed: read-only
})

test("L1 analyst can view investigations but not create them", async ({ page, baseURL }) => {
  const api = await adminApi(baseURL!)
  const l1 = await createUser(api, ["soc_analyst_l1"])
  await api.dispose()
  await login(page, l1.username, l1.password)
  await completePasswordChange(page, l1.password)
  await page.getByRole("navigation", { name: "Main navigation" }).getByRole("link", { name: "Case Management" }).click()
  await expect(page.getByRole("heading", { name: "Case Management", exact: true })).toBeVisible()
  await expect(page.getByRole("button", { name: "New case" })).toHaveCount(0)
})
