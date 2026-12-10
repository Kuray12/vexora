import { expect, test } from "@playwright/test"

import { ADMIN, login, requireAdmin } from "./helpers"

test.beforeAll(() => requireAdmin())

test("sidebar modules fold, open on click and remember the choice", async ({ page }) => {
  await login(page, ADMIN.email, ADMIN.password, { navOpen: false })
  await page.evaluate(() => localStorage.removeItem("vexora.nav.open"))
  await page.goto("/dashboard")
  const nav = page.getByRole("navigation", { name: "Main navigation" })
  const integrations = nav.getByRole("button", { name: /Integrations/ })
  await expect(integrations).toHaveAttribute("aria-expanded", "false")
  await expect(nav.getByRole("button", { name: /Overview/ })).toHaveAttribute("aria-expanded", "true") // current page
  await expect(nav.getByRole("button", { name: /SOC Operations/ })).toHaveAttribute("aria-expanded", "true") // default
  await expect(nav.getByRole("button", { name: /Threat Intelligence/ })).toHaveAttribute("aria-expanded", "false")
  await integrations.click()
  await expect(integrations).toHaveAttribute("aria-expanded", "true")
  await nav.getByRole("link", { name: "LLM Providers" }).click()
  await expect(page.getByRole("heading", { name: "LLM Providers", exact: true })).toBeVisible()
  await page.reload()
  await expect(nav.getByRole("button", { name: /Integrations/ })).toHaveAttribute("aria-expanded", "true")

  // a new sign-in starts again from the defaults
  await page.getByRole("button", { name: "Account menu" }).click()
  await page.getByRole("menuitem", { name: "Sign out" }).click()
  await expect(page).toHaveURL(/\/login/)
  await login(page, ADMIN.email, ADMIN.password, { navOpen: false })
  await expect(nav.getByRole("button", { name: /Integrations/ })).toHaveAttribute("aria-expanded", "false")
  await expect(nav.getByRole("button", { name: /SOC Operations/ })).toHaveAttribute("aria-expanded", "true")
})

test("LLM providers page splits into tabs kept in the URL", async ({ page }) => {
  await login(page, ADMIN.email, ADMIN.password)
  await page.goto("/integrations/llm")
  await expect(page.getByTestId("llm-summary")).toBeVisible()
  await page.getByRole("tab", { name: "Prompt caching" }).click()
  await expect(page).toHaveURL(/tab=caching/)
  await page.getByRole("tab", { name: "Token usage" }).click()
  await expect(page).toHaveURL(/tab=usage/)
  await expect(page.getByLabel("Period")).toBeVisible()
  await page.reload()
  await expect(page.getByRole("tab", { name: "Token usage" })).toHaveAttribute("aria-selected", "true")
})
