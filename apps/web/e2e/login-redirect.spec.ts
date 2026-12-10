import { expect, test } from "@playwright/test"

import { ADMIN, requireAdmin } from "./helpers"

test.beforeAll(() => requireAdmin())

async function signIn(page: import("@playwright/test").Page, next: string) {
  await page.goto(`/login?next=${next}`)
  await page.getByLabel("Email or username").fill(ADMIN.email)
  await page.getByLabel("Password", { exact: true }).fill(ADMIN.password)
  await page.getByRole("button", { name: "Sign in" }).click()
  await page.waitForURL((u) => !u.pathname.startsWith("/login"))
}

// Pentest M2: post-login redirects stay on VEXORA's own origin.
for (const evil of ["/%09/evil.example", "//evil.example", "/%5Cevil.example", "https://evil.example"]) {
  test(`login ignores an off-site next (${evil})`, async ({ page }) => {
    await signIn(page, evil)
    await expect(page).toHaveURL(/\/dashboard/)
  })
}

test("login still honours a same-site next", async ({ page }) => {
  await signIn(page, encodeURIComponent("/alerts?status=new"))
  await expect(page).toHaveURL(/\/alerts\?status=new/)
})
