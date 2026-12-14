import { expect, test } from "@playwright/test"

import { ADMIN, login, requireAdmin, uid } from "./helpers"

test.beforeAll(() => requireAdmin())

// The channel is created paused-free but deleted at the end; "Send test" is never clicked, so no
// message leaves the instance. The webhook is a syntactically valid placeholder.
const WEBHOOK = "https://discord.com/api/webhooks/100000000000000000/e2e-placeholder-token-not-real-0000"

test("notifications: four channel types, Discord connects with rules, edits behind the lock", async ({ page }) => {
  await login(page, ADMIN.email, ADMIN.password)
  const nav = page.getByRole("navigation", { name: "Main" })
  await nav.getByRole("link", { name: "Notifications" }).click()
  await expect(page.getByRole("heading", { name: "Notifications", exact: true })).toBeVisible()
  for (const k of ["telegram", "email", "slack", "discord"]) await expect(page.getByTestId(`kind-${k}`)).toBeVisible()

  const name = `e2e-discord-${uid()}`
  await page.getByTestId("add-discord").click()
  let dialog = page.getByRole("dialog")
  await dialog.getByLabel("Channel name").fill(name)
  await dialog.getByLabel("Webhook URL").fill("https://example.com/api/webhooks/1/abc")
  await dialog.getByRole("button", { name: "Connect" }).click()
  await expect(dialog.getByText(/only Discord webhooks/)).toBeVisible() // other hosts are refused
  await dialog.getByLabel("Webhook URL").fill(WEBHOOK)
  await dialog.getByRole("radio", { name: "Critical only" }).click()
  await dialog.getByRole("button", { name: "Connect" }).click()
  await expect(dialog).toHaveCount(0)

  const row = page.getByTestId(`channel-${name}`)
  await expect(row).toBeVisible()
  await expect(row.getByText("Critical only")).toBeVisible()
  await expect(page.getByTestId("kind-discord").getByText(/Connected/)).toBeVisible()
  await expect(page.getByText(WEBHOOK)).toHaveCount(0) // the secret is never shown

  await page.getByTestId(`edit-${name}`).click()
  dialog = page.getByRole("dialog")
  await dialog.getByRole("button", { name: "Yes, continue" }).click()
  await dialog.getByLabel("Channel name").fill(name + "x")
  await expect(dialog.getByRole("button", { name: "Unlock" })).toBeDisabled()
  await dialog.getByLabel("Channel name").fill(name)
  await dialog.getByRole("button", { name: "Unlock" }).click()
  await dialog.getByRole("radio", { name: "High and above" }).click()
  await dialog.getByRole("button", { name: "Save changes" }).click()
  await expect(dialog).toHaveCount(0)
  await expect(row.getByText("High and above")).toBeVisible()

  await row.getByRole("button", { name: `Delete ${name}` }).click()
  dialog = page.getByRole("dialog")
  await dialog.getByLabel("Channel name").fill(name)
  await dialog.getByRole("button", { name: "Delete" }).click()
  await expect(row).toHaveCount(0)

  await page.getByRole("tab", { name: "Telegram bot & commands" }).click()
  await expect(page.getByText("/case INV-0012")).toBeVisible()
  await page.goto("/integrations/telegram") // old address
  await expect(page).toHaveURL(/\/integrations\/notifications\?tab=telegram/)
})
