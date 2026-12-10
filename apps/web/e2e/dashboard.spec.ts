import { expect, test } from "@playwright/test"

import { ADMIN, login } from "./helpers"

test("dashboard can be customized, saved per user and reset", async ({ page }) => {
  await login(page, ADMIN.email, ADMIN.password)
  await page.goto("/dashboard")
  const security = page.getByTestId("widget-security_activity")
  await expect(security).toBeVisible()

  await page.getByRole("button", { name: "Customize" }).click()
  await page.getByRole("button", { name: "Hide Recent security activity" }).click()
  await expect(security).toHaveCount(0)
  await page.getByRole("radiogroup", { name: "Width of Accounts & access" }).getByRole("radio", { name: "Full" }).click()
  await page.getByRole("button", { name: "Save layout" }).click()
  await expect(page.getByText("Dashboard layout saved")).toBeVisible()

  await page.reload()
  await expect(page.getByTestId("widget-platform")).toBeVisible()
  await expect(page.getByTestId("widget-security_activity")).toHaveCount(0)

  await page.getByRole("button", { name: "Customize" }).click()
  await page.getByRole("button", { name: "Default layout" }).click()
  await expect(page.getByText("Default layout restored")).toBeVisible()
  await expect(page.getByTestId("widget-security_activity")).toBeVisible()
})
