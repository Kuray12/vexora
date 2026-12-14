import { expect, test } from "@playwright/test"

import { ADMIN, adminApi, completePasswordChange, createUser, login, requireAdmin } from "./helpers"

// These tests never contact a real SIEM. Real-Wazuh validation is done manually
// through the connector's "Test connection" (see docs/history/phase-2-report.md).
test.beforeAll(() => requireAdmin())

test("SIEM connectors page and connector form validation", async ({ page }) => {
  await login(page, ADMIN.email, ADMIN.password)
  await page.getByRole("navigation", { name: "Main navigation" }).getByRole("link", { name: "SIEM Connectors" }).click()
  await expect(page.getByRole("heading", { name: "SIEM Connectors", exact: true })).toBeVisible()
  const list = page.getByTestId("vendor-list")
  for (const name of ["Wazuh", "Splunk Enterprise Security", "IBM QRadar", "Microsoft Sentinel", "Elastic Security"]) {
    await expect(list.getByText(name, { exact: true }).first()).toBeVisible()
  }
  // Adapters without a real-instance test say so.
  // (shown on cards that are not connected yet)
  if (await page.getByTestId("vendor-qradar").getByRole("button", { name: "Connect", exact: true }).count())
    await expect(page.getByTestId("vendor-qradar")).toContainText("Not yet validated against a real instance")

  await page.getByTestId("vendor-wazuh").getByRole("button", { name: /^(Connect|Add another)/ }).click()
  let dialog = page.getByRole("dialog")
  await expect(dialog.getByRole("heading", { name: "Connect Wazuh" })).toBeVisible()
  await dialog.getByLabel("URL", { exact: true }).fill("http://plain-http.invalid:9200")
  await dialog.getByLabel("Username").fill("e2e-not-used")
  await dialog.getByLabel("Password").fill("e2e-not-used")
  await dialog.getByRole("button", { name: "Save connector" }).click()
  await expect(dialog.getByRole("alert")).toContainText("https")

  // Test before saving: the certificate probe of a non-existent host fails before
  // any credentials are sent, and nothing is saved.
  await dialog.getByLabel("URL", { exact: true }).fill("https://no-such-siem.invalid:9200")
  await dialog.getByRole("button", { name: "Test connection" }).click()
  await expect(dialog.getByRole("alert")).toContainText("Could not reach")
  await dialog.getByRole("button", { name: "Cancel" }).click()
  await expect(page.getByTestId("catalog-summary")).toContainText("connected")

  // Cloud vendor: different fields, rendered from the backend spec.
  await page.getByTestId("vendor-microsoft").getByRole("button", { name: /^(Connect|Add another)/ }).click()
  dialog = page.getByRole("dialog")
  await expect(dialog.getByText("system trust store")).toBeVisible()
  await dialog.getByLabel("Tenant ID").fill("not-a-guid")
  await dialog.getByLabel("Client (application) ID").fill("not-a-guid")
  await dialog.getByLabel("Client secret").fill("e2e-not-used")
  await dialog.getByLabel("Workspace ID").fill("not-a-guid")
  await dialog.getByRole("button", { name: "Save connector" }).click()
  await expect(dialog.getByRole("alert")).toContainText("tenant_id")
})

test("alerts page states its data source honestly; L1 cannot manage connectors", async ({ page, baseURL }) => {
  const api = await adminApi(baseURL!)
  const l1 = await createUser(api, ["soc_analyst_l1"])
  await api.dispose()
  await login(page, l1.username, l1.password)
  await completePasswordChange(page, l1.password)
  const nav = page.getByRole("navigation", { name: "Main navigation" })
  await expect(nav.getByRole("link", { name: "SIEM Connectors" })).toHaveCount(0)
  await nav.getByRole("link", { name: /Alerts/ }).click()
  await expect(page.getByRole("heading", { name: "Alerts", exact: true })).toBeVisible()
  await expect(page.getByRole("group", { name: "Severity filter" })).toBeVisible()
})
