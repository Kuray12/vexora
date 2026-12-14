import { expect, test } from "@playwright/test"

import { ADMIN, login, requireAdmin } from "./helpers"

// Read-only: no source is created (that would contact external feeds) and no
// hunt is run against the connected SIEM.
test.beforeAll(() => requireAdmin())

test("threat intel sources catalogue and connect form", async ({ page }) => {
  await login(page, ADMIN.email, ADMIN.password)
  await page.getByRole("navigation", { name: "Main navigation" }).getByRole("link", { name: "Threat Intelligence Sources" }).click()
  await expect(page.getByRole("heading", { name: "Threat Intelligence Sources", exact: true })).toBeVisible()
  const list = page.getByTestId("vendor-list")
  for (const name of ["MISP", "OpenCTI", "abuse.ch ThreatFox", "abuse.ch URLhaus", "AlienVault OTX", "AbuseIPDB", "NVD (NIST)", "CISA KEV", "FIRST EPSS"]) {
    await expect(list.getByText(name, { exact: true }).first()).toBeVisible()  // vendor (and instance) name
  }
  await expect(list.getByText("Vulnerability intelligence (public)")).toBeVisible()

  await page.getByTestId("vendor-threatfox").getByRole("button", { name: /^(Connect|Add another)/ }).click()
  const d = page.getByRole("dialog")
  await expect(d.getByRole("heading", { name: "Connect abuse.ch ThreatFox" })).toBeVisible()
  await d.getByLabel("Auth-Key").fill("short")
  await d.getByRole("button", { name: "Save connector" }).click()
  await expect(d.getByRole("alert")).toContainText("auth_key")
  await d.getByRole("button", { name: "Cancel" }).click()
})

test("IOC intelligence, vulnerabilities and hunting pages state their data honestly", async ({ page }) => {
  await login(page, ADMIN.email, ADMIN.password)
  await page.goto("/intel/iocs")
  await expect(page.getByRole("heading", { name: "IOC Intelligence", exact: true })).toBeVisible()
  await expect(page.getByText("Sighted entities")).toBeVisible()
  await page.getByRole("tab", { name: "indicators" }).click()
  await expect(page.getByRole("group", { name: "Type filter" })).toBeVisible()

  await page.goto("/vulnerabilities")
  await expect(page.getByRole("heading", { name: "Vulnerabilities", exact: true })).toBeVisible()
  await expect(page.getByTestId("vuln-sources")).toContainText("Enrichment: CISA KEV")
  await page.getByRole("tab", { name: "By asset" }).click()

  await page.goto("/hunting")
  await expect(page.getByRole("heading", { name: "Threat Hunting", exact: true })).toBeVisible()
  // Splunk (SPL allowlist) and QRadar (AQL SELECT) are supported read-only
  await expect(page.getByText(/no outputlookup, collect, sendemail, subsearches or macros/)).toBeVisible()
})