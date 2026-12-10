import { expect, test } from "@playwright/test"

import { ADMIN, login, requireAdmin } from "./helpers"

// Read-only: nothing is connected, enabled, requested or executed.
test.beforeAll(() => requireAdmin())

test("EDR and network catalogues list the supported vendors", async ({ page }) => {
  await login(page, ADMIN.email, ADMIN.password)
  await page.goto("/integrations/edr")
  await expect(page.getByRole("heading", { name: "EDR / XDR", exact: true })).toBeVisible()
  const list = page.getByTestId("vendor-list")
  for (const name of ["CrowdStrike Falcon", "SentinelOne", "Trellix ePO", "Acronis Cyber Protect Cloud", "Wazuh active response"]) {
    await expect(list.getByText(name, { exact: true }).first()).toBeVisible()
  }
  await expect(page.getByTestId("vendor-crowdstrike")).toContainText("contain host")
  await expect(page.getByTestId("vendor-crowdstrike")).toContainText("imports alerts (optional)")
  await page.goto("/integrations/network")
  for (const name of ["Palo Alto Networks (PAN-OS)", "Fortinet FortiGate", "Huawei USG / HiSecEngine"]) {
    await expect(page.getByTestId("vendor-list").getByText(name, { exact: true })).toBeVisible()
  }
})

test("playbooks, response actions and approvals pages", async ({ page }) => {
  await login(page, ADMIN.email, ADMIN.password)
  const nav = page.getByRole("navigation", { name: "Main navigation" })
  await nav.getByRole("link", { name: "Playbooks" }).click()
  await expect(page.getByRole("heading", { name: "Playbooks", exact: true })).toBeVisible()
  const books = page.getByTestId("playbook-list")
  await expect(books.getByText("Block brute-force source")).toBeVisible()
  await expect(page.getByTestId("playbook-vx-pb-malware-contain")).toContainText("Contain host")

  await nav.getByRole("link", { name: "Response Actions" }).click()
  await expect(page.getByRole("heading", { name: "Response Actions", exact: true })).toBeVisible()
  await page.getByRole("button", { name: "Request action" }).click()
  const dlg = page.getByTestId("request-action")
  await dlg.getByLabel("Action").selectOption("edr.isolate_incident_workload")
  await expect(dlg).toContainText("Isolate the workload of an incident")
  await page.keyboard.press("Escape")

  await nav.getByRole("link", { name: "Approvals" }).click()
  await expect(page.getByRole("heading", { name: "Approvals", exact: true })).toBeVisible()
  await expect(page.getByTestId("action-list").filter({ visible: true })).toBeVisible()
})

test("storage providers catalogue (read-only)", async ({ page }) => {
  await login(page, ADMIN.email, ADMIN.password)
  await page.getByRole("navigation", { name: "Main navigation" }).getByRole("link", { name: "Storage Providers" }).click()
  await expect(page.getByRole("heading", { name: "Storage Providers", exact: true })).toBeVisible()
  for (const name of ["Amazon S3", "MinIO (self-hosted)", "Wasabi", "Cloudflare R2", "Backblaze B2"]) {
    await expect(page.getByTestId("vendor-list").getByText(name, { exact: true })).toBeVisible()
  }
})
