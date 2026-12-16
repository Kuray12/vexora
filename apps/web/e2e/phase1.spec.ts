import { expect, test } from "@playwright/test"

import {
  ADMIN,
  adminApi,
  completePasswordChange,
  createUser,
  login,
  loginExpectMfa,
  requireAdmin,
  submitLogin,
  platformState,
  totp,
  uid,
} from "./helpers"

test.beforeAll(() => requireAdmin())

test("unauthenticated visitors are redirected to sign-in", async ({ page }) => {
  await page.goto("/admin/users")
  await expect(page).toHaveURL(/\/login\?next=%2Fadmin%2Fusers/)
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible()
  await expect(page.getByText("Powered by Clarus-IT")).toBeVisible()
})

test("invalid credentials show a generic error", async ({ page }) => {
  await submitLogin(page, `ghost-${uid()}@test.vexora.invalid`, "wrong-password")
  await expect(page.getByRole("alert").filter({ hasText: "Invalid credentials" })).toBeVisible()
  await expect(page).toHaveURL(/\/login/)
})

test("sign-in card shows both logos and no self-service reset link", async ({ page }) => {
  await page.goto("/login")
  const logos = page.getByTestId("auth-logos")
  await expect(logos.getByAltText("VEXORA")).toBeVisible()
  await expect(logos.getByAltText("Clarus IT")).toBeVisible()
  await expect(page.getByRole("button", { name: "Forgot password?" })).toHaveCount(0)
})

test("admin signs in, sees an honest dashboard and signs out", async ({ page, baseURL }) => {
  const { hasConnector } = await platformState(baseURL!)
  await login(page, ADMIN.email, ADMIN.password)
  await expect(page).toHaveURL(/\/dashboard/)
  await expect(page.getByRole("heading", { name: "Dashboard" })).toBeVisible()
  // SOC widgets come from real data; nothing is labelled as a future phase.
  await expect(page.getByText(/Phase \d/)).toHaveCount(0)
  if (hasConnector) {
    await expect(page.getByTestId("widget-posture")).toContainText("Open incidents")
    await expect(page.getByTestId("integration-health")).toBeVisible()
    await expect(page.getByText("No security data source connected")).toHaveCount(0)
  } else {
    // no SIEM: alert figures are withheld (the badge only shows when no connector exists at all)
    await expect(page.getByText("Some figures are not available yet")).toBeVisible()
  }
  // Real platform metrics computed from the database.
  await expect(page.getByText("active users")).toBeVisible()
  await expect(page.getByText("Recent security activity")).toBeVisible()
  await expect(page.getByRole("contentinfo")).toContainText("Powered by Clarus-IT")

  await page.getByRole("button", { name: "Account menu" }).click()
  await page.getByRole("menuitem", { name: "Sign out" }).click()
  await expect(page).toHaveURL(/\/login/)
  await page.goto("/dashboard")
  await expect(page).toHaveURL(/\/login/)
})

test("admin creates a user; the user must change the temporary password", async ({ page, browser, baseURL }) => {
  await login(page, ADMIN.email, ADMIN.password)
  await page.getByRole("link", { name: "Users" }).click()
  await expect(page.getByRole("heading", { name: "Users" })).toBeVisible()

  const tag = uid()
  await page.getByRole("button", { name: "Create user" }).click()
  const dialog = page.getByRole("dialog")
  await dialog.getByLabel("Full name").fill(`E2E Analyst ${tag}`)
  await dialog.getByLabel("E-mail").fill(`e2e-analyst-${tag}@test.vexora.invalid`)
  await dialog.getByLabel("Username").fill(`e2e_analyst_${tag}`)
  await dialog.getByLabel("SOC Analyst L1").check()
  await dialog.getByRole("button", { name: "Create user" }).click()

  const temp = (await page.getByTestId("temporary-password").textContent())?.trim() ?? ""
  expect(temp.length).toBe(20)
  await page.getByRole("button", { name: "Done" }).click()

  // The new analyst signs in in a separate browser context.
  const ctx = await browser.newContext({ baseURL })
  const analyst = await ctx.newPage()
  await login(analyst, `e2e_analyst_${tag}`, temp)
  await completePasswordChange(analyst, temp)
  await expect(analyst.getByRole("heading", { name: "Dashboard" })).toBeVisible()

  // RBAC-filtered navigation: SOC modules (planned) visible, administration hidden.
  const nav = analyst.getByRole("navigation", { name: "Main navigation" })
  await expect(nav.getByRole("link", { name: /Alerts/ })).toBeVisible()
  await expect(nav.getByRole("link", { name: "Users" })).toHaveCount(0)
  await expect(nav.getByRole("link", { name: "Audit Logs" })).toHaveCount(0)

  // Every module is implemented; the analyst can open the AI Copilot (ai.execute).
  await nav.getByRole("link", { name: /AI Copilot/ }).click()
  await expect(analyst.getByRole("heading", { name: "AI Copilot", exact: true })).toBeVisible()

  // Direct navigation to an admin page is refused by the backend.
  await analyst.goto("/admin/users")
  await expect(analyst.getByText("Access denied")).toBeVisible()

  // Admin disables the analyst → the analyst's session ends immediately.
  await page.getByPlaceholder("Search name, e-mail, username").fill(`e2e_analyst_${tag}`)
  await page.getByRole("link", { name: `E2E Analyst ${tag}` }).click()
  await page.getByRole("button", { name: "Disable user" }).click()
  await page.getByRole("dialog").getByRole("button", { name: "Disable" }).click()
  await expect(page.getByText("Disabled", { exact: true }).first()).toBeVisible()

  await analyst.goto("/dashboard")
  await expect(analyst).toHaveURL(/\/login/)
  await ctx.close()
})

test("administrator cannot assign roles above their privileges (UI mirrors backend)", async ({ page, baseURL }) => {
  const api = await adminApi(baseURL!)
  const adm = await createUser(api, ["administrator"])
  await login(page, adm.username, adm.password)
  const finalPw = await completePasswordChange(page, adm.password)
  expect(finalPw).toBeTruthy()
  await page.goto("/admin/users")
  await page.getByRole("button", { name: "Create user" }).click()
  const dialog = page.getByRole("dialog")
  await expect(dialog.getByLabel("SOC Analyst L1")).toBeEnabled()
  await expect(dialog.getByLabel("Super Admin")).toBeDisabled()
  await expect(dialog.getByLabel("SOC Manager")).toBeDisabled()
  await api.dispose()
})

test("custom role lifecycle and read-only system roles", async ({ page }) => {
  await login(page, ADMIN.email, ADMIN.password)
  await page.goto("/admin/roles")
  await page.getByRole("link", { name: "Viewer" }).click()
  await expect(page.getByText("System roles are defined in code")).toBeVisible()
  await expect(page.getByLabel("dashboard.read")).toBeDisabled()

  await page.goto("/admin/roles")
  const name = `E2E Shift Lead ${uid()}`
  await page.getByRole("button", { name: "Create role" }).click()
  await page.getByRole("dialog").getByLabel("Name").fill(name)
  await page.getByRole("dialog").getByRole("button", { name: "Create role" }).click()
  await expect(page.getByRole("heading", { name })).toBeVisible()
  await page.getByLabel("audit.read").check()
  await page.getByLabel("dashboard.read").check()
  await page.getByRole("button", { name: "Save changes" }).click()
  await expect(page.getByText("2 of")).toBeVisible()

  await page.getByRole("button", { name: "Delete" }).click()
  await page.getByRole("dialog").getByRole("button", { name: "Delete role" }).click()
  await expect(page).toHaveURL(/\/admin\/roles$/)
  await expect(page.getByRole("link", { name })).toHaveCount(0)
})

test("user enrols MFA and must use it at next sign-in", async ({ page, baseURL }) => {
  const api = await adminApi(baseURL!)
  const u = await createUser(api, ["viewer"])
  await api.dispose()

  await login(page, u.email, u.password)
  const pw = await completePasswordChange(page, u.password)
  await expect(page.getByRole("heading", { name: "Dashboard" })).toBeVisible()
  // Viewer: only the dashboard is in the navigation.
  const nav = page.getByRole("navigation", { name: "Main navigation" })
  await expect(nav.getByRole("link")).toHaveCount(1)

  await page.goto("/account")
  await page.locator("#mfa-enroll-pw").fill(pw) // enrolment needs the password again
  await page.getByRole("button", { name: "Set up authenticator" }).click()
  const secret = ((await page.getByTestId("mfa-secret").textContent()) ?? "").replace(/\s/g, "")
  expect(secret.length).toBeGreaterThanOrEqual(16)
  await page.getByLabel("Verification code").fill(totp(secret))
  await page.getByRole("button", { name: "Confirm and enable" }).click()
  await expect(page.getByText("Enabled", { exact: false }).first()).toBeVisible()

  await page.getByRole("button", { name: "Account menu" }).click()
  await page.getByRole("menuitem", { name: "Sign out" }).click()

  await loginExpectMfa(page, u.email, pw)
  await page.getByLabel("Verification code").fill("000000")
  await page.getByRole("button", { name: "Verify" }).click()
  await expect(page.getByRole("alert").filter({ hasText: "Invalid verification code" })).toBeVisible()
  // Next time-step code: valid and not yet used (the enrolment code cannot be replayed).
  await page.getByLabel("Verification code").fill(totp(secret, 1))
  await page.getByRole("button", { name: "Verify" }).click()
  await expect(page.getByRole("heading", { name: "Dashboard" })).toBeVisible()
})

test("audit log records administrative activity", async ({ page }) => {
  await login(page, ADMIN.email, ADMIN.password)
  await page.goto("/admin/audit")
  await expect(page.getByRole("heading", { name: "Audit Logs" })).toBeVisible()
  await page.getByPlaceholder("Search actor, action, resource").fill("user.create")
  await expect(page.getByRole("cell", { name: /User created/ }).first()).toBeVisible()
  await page.getByRole("cell", { name: /User created/ }).first().click()
  await expect(page.getByText("Details")).toBeVisible()
  // Temporary passwords never appear in audit details.
  await expect(page.locator("pre")).not.toContainText("temporary_password")
})

test("mobile layout uses an off-canvas navigation", async ({ browser, baseURL }) => {
  const ctx = await browser.newContext({ baseURL, viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true })
  const page = await ctx.newPage()
  await login(page, ADMIN.email, ADMIN.password)
  await expect(page.getByRole("heading", { name: "Dashboard" })).toBeVisible()
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth)
  expect(overflow).toBe(false)
  await page.getByRole("button", { name: "Open navigation" }).click()
  await page.getByRole("dialog").getByRole("link", { name: "Users" }).click()
  await expect(page.getByRole("heading", { name: "Users" })).toBeVisible()
  await ctx.close()
})
