import { expect, test } from "@playwright/test"

import { ADMIN, login, requireAdmin } from "./helpers"

// Read-only: verifies the audit chain and shows the retention settings without saving.
test.beforeAll(() => requireAdmin())

test("audit log integrity can be verified and retention is configurable", async ({ page }) => {
  await login(page, ADMIN.email, ADMIN.password)
  await page.goto("/admin/audit")
  await page.getByRole("button", { name: "Verify integrity" }).click()
  await expect(page.getByTestId("chain-result")).toContainText("Chain intact")
  await page.goto("/admin/settings")
  const ret = page.getByTestId("retention")
  await expect(ret.getByLabel("Audit log (days)")).toBeVisible()
  await expect(ret.getByRole("button", { name: "Save retention" })).toBeDisabled()
})
