import { expect, test } from "@playwright/test"

import { ADMIN, login, requireAdmin } from "./helpers"

test.beforeAll(() => requireAdmin())

// Read-only against the instance: the dialog is unlocked and cancelled, nothing is saved.
test("a connected integration shows its status in the catalog and edits only after a name check", async ({ page }) => {
  await login(page, ADMIN.email, ADMIN.password)
  await page.goto("/integrations/threat-intel")
  await expect(page.getByTestId("catalog-summary")).toBeVisible()
  const edit = page.locator("[data-testid^=edit-]").first()
  test.skip((await edit.count()) === 0, "no connected source to edit on this instance")
  const card = page.locator("[data-testid^=connected-]").first()
  const name = (await card.locator("span").first().innerText()).trim()
  await expect(card.getByText(/Connected|Paused|Needs test|Error|Degraded/)).toBeVisible()

  await edit.click()
  let dialog = page.getByRole("dialog")
  await expect(dialog.getByRole("heading", { name: /Unlock configuration/ })).toBeVisible()
  await dialog.getByRole("button", { name: "No, keep it locked" }).click()
  await expect(dialog).toHaveCount(0)

  await edit.click()
  dialog = page.getByRole("dialog")
  await dialog.getByRole("button", { name: "Yes, continue" }).click()
  await dialog.getByLabel("Connector name").fill(name.toUpperCase() + "x")
  await expect(dialog.getByRole("button", { name: "Unlock" })).toBeDisabled()
  await dialog.getByLabel("Connector name").fill(name)
  await dialog.getByRole("button", { name: "Unlock" }).click()
  await expect(dialog.getByRole("heading", { name: `Edit ${name}` })).toBeVisible()
  await expect(dialog.getByRole("button", { name: "Save changes" })).toBeVisible()
  await dialog.getByRole("button", { name: "Cancel" }).click()
})
