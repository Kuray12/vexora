import { expect, test } from "@playwright/test"

import { ADMIN, login, requireAdmin } from "./helpers"

// Read-only: works on whatever entities this instance has ingested.
test.beforeAll(() => requireAdmin())

test("attack graph and timeline from an entity", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 })
  await login(page, ADMIN.email, ADMIN.password)
  await page.getByRole("navigation", { name: "Main navigation" }).getByRole("link", { name: "Attack Graph" }).click()
  await expect(page.getByRole("heading", { name: "Attack Graph", exact: true })).toBeVisible()
  await expect(page.getByText("Choose a starting point")).toBeVisible()

  await page.getByLabel("Search entity").click()
  const options = page.getByRole("listbox", { name: "Entities" }).getByRole("option")
  await expect(page.getByRole("listbox", { name: "Entities" })).toBeVisible()
  await page.waitForTimeout(500) // debounce + query
  if ((await options.count()) === 0) {
    await expect(page.getByText("No entity matches")).toBeVisible()
    return
  }
  await options.first().click()
  await expect(page).toHaveURL(/entity=[0-9a-f-]+/)
  await expect(page.getByTestId("graph-canvas")).toBeVisible()
  await expect(page.getByRole("list", { name: "Legend" })).toContainText("Observed")
  await expect(page.getByText("Centered on")).toBeVisible()

  await page.getByTestId("graph-canvas").locator("[data-node]").first().click()
  await expect(page.getByText(/^(Alert|Entity · )/).first()).toBeVisible()

  await page.getByRole("main").getByRole("link", { name: "Timeline", exact: true }).first().click()
  await expect(page).toHaveURL(/\/timeline\?entity=/)
  await expect(page.getByRole("heading", { name: "Event Timeline", exact: true })).toBeVisible()
  await expect(page.getByTestId("timeline")).toBeVisible()
  await expect(page.getByTestId("timeline")).toContainText("UTC")
})
