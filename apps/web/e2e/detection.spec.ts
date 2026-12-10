import { expect, test } from "@playwright/test"

import { adminApi, completePasswordChange, createUser, login, requireAdmin } from "./helpers"

// Read-only: no rule is saved, no backtest or AI draft is run.
test.beforeAll(() => requireAdmin())

test("threat actors page and detection rule editor validation", async ({ page, baseURL }) => {
  const api = await adminApi(baseURL!)
  const eng = await createUser(api, ["security_engineer", "soc_analyst_l2"])
  await api.dispose()
  await login(page, eng.username, eng.password)
  await completePasswordChange(page, eng.password)

  const nav = page.getByRole("navigation", { name: "Main navigation" })
  await nav.getByRole("link", { name: "Threat Actors" }).click()
  await expect(page.getByRole("heading", { name: "Threat Actors", exact: true })).toBeVisible()
  await expect(page.getByText("Seen in your alerts")).toBeVisible()
  await expect(page.getByRole("group", { name: "Kind filter" })).toBeVisible()

  await nav.getByRole("link", { name: "Detection Engineering" }).click()
  await expect(page.getByRole("heading", { name: "Detection Engineering", exact: true })).toBeVisible()
  // Built-in Sigma libraries (read-only here: nothing is enabled by the test)
  await expect(page.getByTestId("library-meta")).toContainText("SigmaHQ rules · release")
  await expect(page.getByTestId("library-meta")).toContainText("Detection Rule License (DRL) 1.1")
  await expect(page.getByTestId("library-sources")).toContainText("ThreatDefence Agentic Attack Detections")
  await expect(page.getByTestId("library-sources")).toContainText("MIT License")
  await expect(page.getByTestId("siem-data")).toBeVisible()
  await expect(page.getByTestId("library-table").getByRole("row").nth(1)).toBeVisible()
  await page.getByTestId("library-table").getByRole("row").nth(1).click()
  await expect(page.getByTestId("library-rule")).toContainText("Author:")
  await page.getByLabel("Availability filter").selectOption("unsupported")
  await expect(page.getByTestId("library-table")).toContainText("not supported")

  // VEXORA analytics (read-only: nothing is enabled or tuned here)
  await page.getByRole("tab", { name: "VEXORA analytics" }).click()
  await expect(page.getByTestId("analytics-intro")).toContainText("any connected SIEM")
  await page.getByTestId("analytics-list").getByText("Successful login after repeated failures").click()
  const detail = page.getByTestId("analytic-detail")
  await expect(detail).toContainText("Recommended response")
  for (const siem of ["Wazuh", "Elastic", "Splunk", "Microsoft Sentinel", "IBM QRadar"]) {
    await expect(detail.getByText(siem, { exact: true })).toBeVisible()
  }

  await page.getByRole("tab", { name: "My rules" }).click()
  await page.getByRole("link", { name: "New rule" }).click()
  await expect(page.getByRole("heading", { name: "New Sigma rule" })).toBeVisible()
  const validation = page.getByTestId("validation")
  await expect(validation).toContainText("Valid Sigma rule")
  const editor = page.getByLabel("Sigma rule")
  const text = await editor.inputValue()
  await editor.fill(text.replace("condition: selection", "condition: missing_selection"))
  await expect(validation).toContainText("Not a valid Sigma rule")
  await expect(validation).toContainText("missing_selection")

  await page.goto("/detection?tab=coverage")
  await expect(page.getByTestId("coverage-note")).toContainText("not proof the technique is undetected")
})

test("L1 analyst has no detection engineering", async ({ page, baseURL }) => {
  const api = await adminApi(baseURL!)
  const l1 = await createUser(api, ["soc_analyst_l1"])
  await api.dispose()
  await login(page, l1.username, l1.password)
  await completePasswordChange(page, l1.password)
  await expect(page.getByRole("navigation", { name: "Main navigation" }).getByRole("link", { name: "Detection Engineering" })).toHaveCount(0)
})
