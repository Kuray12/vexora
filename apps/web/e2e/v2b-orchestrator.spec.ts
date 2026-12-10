import { expect, test } from "@playwright/test"

import { ADMIN, adminApi, completePasswordChange, createUser, login, platformState, requireAdmin, uid } from "./helpers"

test.beforeAll(() => requireAdmin())

test("analyst previews and submits a request; the real worker executes it", async ({ page, baseURL }) => {
  const state = await platformState(baseURL!)
  const missing = [!state.telemetry && "telemetry", !state.llm && "llm"].filter(Boolean)
  await login(page, ADMIN.email, ADMIN.password)
  await page.getByRole("navigation", { name: "Main navigation" }).getByRole("link", { name: "AI SOC Orchestrator" }).click()
  await expect(page.getByRole("heading", { name: "AI SOC Orchestrator" })).toBeVisible()
  await expect(page.getByText("Workers online")).toBeVisible()
  await expect(page.getByText("Operational", { exact: true })).toBeVisible()

  await page.getByRole("button", { name: "Submit analysis request" }).click()
  const dialog = page.getByRole("dialog")
  await dialog.getByLabel("Title (display only)").fill(`E2E TEST FIXTURE ${uid()}: brute force then success`)
  await dialog.getByLabel("brute_force", { exact: true }).check()
  await dialog.getByLabel("successful_login_after_failures").check()
  await dialog.getByLabel("privileged_account").check()
  await dialog.getByRole("button", { name: "Preview plan" }).click()
  const preview = dialog.getByTestId("plan-preview")
  await expect(preview).toContainText("authentication_attack")
  await expect(preview).toContainText("Triage Analyst")
  if (missing.length) await expect(preview).toContainText(`will block: ${missing.join(", ")}`)
  await dialog.getByRole("button", { name: "Submit to orchestrator" }).click()

  await expect(page).toHaveURL(/\/ai\/executions\/[0-9a-f-]+$/)
  // The worker container picks the step up; the page polls.
  await expect(page.getByText("rule-based, no AI")).toBeVisible({ timeout: 20_000 })
  if (!state.telemetry) await expect(page.getByText("Missing: Security telemetry source (SIEM connector)").first()).toBeVisible({ timeout: 20_000 })
  if (!state.llm) await expect(page.getByText("Missing: AI model gateway with a configured provider").first()).toBeVisible({ timeout: 20_000 })
  if (missing.length) await expect(page.getByText("Blocked by dependency")).toBeVisible({ timeout: 20_000 })
  await expect(page.getByText("Escalated", { exact: true }).first()).toBeVisible()
  await expect(page.getByText("Decision log")).toBeVisible()
})

test("agent workforce shows honest readiness; admin can edit limits", async ({ page, baseURL }) => {
  const state = await platformState(baseURL!)
  await login(page, ADMIN.email, ADMIN.password)
  await page.goto("/ai/agents")
  await expect(page.getByRole("heading", { name: "Agent Workforce" })).toBeVisible()
  await expect(page.getByRole("button", { name: /Triage Analyst/ })).toContainText("Ready · rule-based")
  // Investigation needs telemetry and an active AI provider; this instance may have both.
  await expect(page.getByRole("button", { name: /Investigation Analyst/ })).toContainText(
    state.telemetry && state.llm ? "Ready" : "Blocked by dependency")
  await page.getByRole("button", { name: /Penetration Tester/ }).click()
  const sheet = page.getByRole("dialog")
  await expect(sheet.getByText("Tool allowlist", { exact: true })).toBeVisible()
  await expect(sheet.getByText("Approved, isolated assessment execution policy")).toBeVisible()
  // Edit a limit, verify, and restore it (each save is awaited, so the restore always lands).
  const original = await sheet.getByLabel("Timeout (seconds)").inputValue()
  const changed = original === "1500" ? "1600" : "1500"
  const saved = () => page.waitForResponse((r) => r.url().includes("/api/v1/agents/penetration_tester") && r.request().method() === "PATCH" && r.ok())
  await sheet.getByLabel("Timeout (seconds)").fill(changed)
  await Promise.all([saved(), sheet.getByRole("button", { name: "Save limits" }).click()])
  await expect(sheet.getByLabel("Timeout (seconds)")).toHaveValue(changed)
  await sheet.getByLabel("Timeout (seconds)").fill(original)
  await Promise.all([saved(), sheet.getByRole("button", { name: "Save limits" }).click()])
  await expect(sheet.getByLabel("Timeout (seconds)")).toHaveValue(original)
})

test("schedule lifecycle: create, run now, history, delete", async ({ page }) => {
  await login(page, ADMIN.email, ADMIN.password)
  await page.goto("/ai/operations")
  const name = `E2E nightly hunt ${uid()}`
  await page.getByRole("button", { name: "New schedule" }).click()
  const dialog = page.getByRole("dialog")
  await dialog.getByLabel("Name").fill(name)
  await dialog.getByLabel("Cron expression").fill("* * * * *")
  await dialog.getByLabel("Timezone (IANA)").fill("Asia/Jakarta")
  await dialog.getByRole("button", { name: "Create" }).click()
  await expect(dialog.getByRole("alert")).toContainText("every 5 minutes")
  await dialog.getByLabel("Cron expression").fill("0 2 * * *")
  await dialog.getByRole("button", { name: "Create" }).click()

  const row = page.getByRole("row", { name: new RegExp(name) })
  await expect(row).toContainText("0 2 * * *")
  await row.getByRole("button", { name: "Run now" }).click()
  await expect(page.getByText("Operation triggered")).toBeVisible()
  await row.getByRole("button", { name: "Execution history" }).click()
  await expect(page.getByRole("dialog").getByText("manual")).toBeVisible()
  await page.getByRole("dialog").getByRole("link", { name: "View run" }).click()
  await expect(page.getByText("Threat Hunter").first()).toBeVisible()

  await page.goto("/ai/operations")
  await page.getByRole("row", { name: new RegExp(name) }).getByRole("button", { name: "Delete schedule" }).click()
  await page.getByRole("dialog").getByRole("button", { name: "Delete" }).click()
  await expect(page.getByRole("row", { name: new RegExp(name) })).toHaveCount(0)
})

test("RBAC: L1 can submit but cannot control runs or schedules; viewer has no AI pages", async ({ page, browser, baseURL }) => {
  const api = await adminApi(baseURL!)
  const l1 = await createUser(api, ["soc_analyst_l1"])
  const viewer = await createUser(api, ["viewer"])
  await api.dispose()

  await login(page, l1.username, l1.password)
  await completePasswordChange(page, l1.password)
  await page.goto("/ai/operations")
  await expect(page.getByRole("heading", { name: "Autonomous Operations" })).toBeVisible()
  await expect(page.getByRole("button", { name: "New schedule" })).toHaveCount(0)
  await page.goto("/ai/orchestrator")
  await expect(page.getByRole("button", { name: "Submit analysis request" })).toBeVisible()

  const ctx = await browser.newContext({ baseURL })
  const vp = await ctx.newPage()
  await login(vp, viewer.username, viewer.password)
  await completePasswordChange(vp, viewer.password)
  const nav = vp.getByRole("navigation", { name: "Main navigation" })
  await expect(nav.getByRole("link", { name: "AI SOC Orchestrator" })).toHaveCount(0)
  await ctx.close()
})
