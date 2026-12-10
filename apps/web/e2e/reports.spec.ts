import { readFileSync } from "node:fs"
import { createHash } from "node:crypto"

import { expect, test } from "@playwright/test"

import { ADMIN, adminApi, completePasswordChange, createUser, login, platformState, requireAdmin } from "./helpers"

test.beforeAll(() => requireAdmin())

test("generate a PDF report for a custom period and download it", async ({ page }) => {
  await login(page, ADMIN.email, ADMIN.password)
  await page.getByRole("navigation", { name: "Main navigation" }).getByRole("link", { name: "Reports" }).click()
  await expect(page.getByRole("heading", { name: "Reports", exact: true })).toBeVisible()

  await page.getByRole("radio", { name: /Security & Access Report/ }).click()
  await page.getByRole("button", { name: "Custom" }).click()
  const today = await page.getByLabel("End date (inclusive)").inputValue()
  const [y, m, d] = today.split("-").map(Number)
  const start = new Date(Date.UTC(y!, m! - 1, d! - 13)).toISOString().slice(0, 10)
  await page.getByLabel("Start date").fill(start)
  await page.getByLabel("Timezone (IANA)").fill("Asia/Jakarta")
  await expect(page.getByTestId("period-summary")).toContainText("14 days")
  await page.getByLabel("Title (optional)").fill("E2E access review")

  // Invalid range is rejected client-side before any request.
  await page.getByLabel("End date (inclusive)").fill(start)
  await page.getByLabel("Start date").fill(today)
  await expect(page.getByRole("alert").filter({ hasText: "end date is before" })).toBeVisible()
  await page.getByLabel("Start date").fill(start)
  await page.getByLabel("End date (inclusive)").fill(today)

  const downloadPromise = page.waitForEvent("download")
  await page.getByRole("button", { name: "Generate PDF" }).click()
  const download = await downloadPromise
  expect(download.suggestedFilename()).toMatch(/^vexora-security-access-.*\.pdf$/)
  const file = readFileSync((await download.path())!)
  expect(file.subarray(0, 5).toString()).toBe("%PDF-")

  const row = page.getByRole("row", { name: /E2E access review/ }).first()
  await expect(row).toBeVisible()
  await expect(row).toContainText("Asia/Jakarta")
  // The listed digest prefix matches the downloaded bytes.
  const digest = createHash("sha256").update(file).digest("hex")
  await expect(row.getByText(`${digest.slice(0, 12)}…`)).toBeVisible()
})

test("L1 analyst can view reports but not generate them", async ({ page, baseURL }) => {
  const api = await adminApi(baseURL!)
  const l1 = await createUser(api, ["soc_analyst_l1"])
  await api.dispose()
  await login(page, l1.username, l1.password)
  await completePasswordChange(page, l1.password)
  await page.goto("/reports")
  await expect(page.getByText("Generated reports")).toBeVisible()
  await expect(page.getByRole("button", { name: "Generate PDF" })).toHaveCount(0)
})

test("SOC report lists the nine sections with honest availability and downloads", async ({ page, baseURL }) => {
  // The Alerts section becomes available once a SIEM connector is configured.
  const { hasConnector } = await platformState(baseURL!)
  await login(page, ADMIN.email, ADMIN.password)
  await page.goto("/reports")
  const sections = page.getByRole("list", { name: "SOC Operations Report sections" })
  for (const s of ["Alerts", "Cases", "Incidents", "Investigations", "Attack Graph", "Vulnerabilities",
    "Execution History", "Response Actions", "Approvals"]) {
    await expect(sections.getByText(s, { exact: true })).toBeVisible()
  }
  // Every module exists now; only Alerts waits for a SIEM connector.
  await expect(sections.getByText("not yet available")).toHaveCount(hasConnector ? 0 : 1)
  await page.getByRole("radio", { name: /SOC Operations Report/ }).click()
  await page.getByRole("button", { name: "Last 30 days" }).click()
  const downloadPromise = page.waitForEvent("download")
  await page.getByRole("button", { name: "Generate PDF" }).click()
  const download = await downloadPromise
  expect(download.suggestedFilename()).toMatch(/^vexora-soc-operations-.*\.pdf$/)
  expect(readFileSync((await download.path())!).subarray(0, 5).toString()).toBe("%PDF-")
})
