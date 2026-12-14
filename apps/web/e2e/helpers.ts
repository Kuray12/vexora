/**
 * E2E helpers. Every account created here is synthetic test data on the
 * reserved `.invalid` TLD and is prefixed `e2e-`.
 */
import { createHmac, randomBytes } from "node:crypto"

import { expect, request, type APIRequestContext, type Page } from "@playwright/test"

export const ADMIN = {
  email: process.env.E2E_ADMIN_EMAIL ?? "",
  password: process.env.E2E_ADMIN_PASSWORD ?? "",
}

export function requireAdmin() {
  if (!ADMIN.email || !ADMIN.password) {
    throw new Error("Set E2E_ADMIN_EMAIL / E2E_ADMIN_PASSWORD (see docs/07-development-environment.md)")
  }
}

export function uid(): string {
  return randomBytes(4).toString("hex")
}

/** Submit the sign-in form (does not wait for success). */
export async function submitLogin(page: Page, identifier: string, password: string) {
  await page.goto("/login")
  await page.getByLabel("Email or username").fill(identifier)
  await page.getByLabel("Password", { exact: true }).fill(password)
  await page.getByRole("button", { name: "Sign in" }).click()
}

/** Sign in and wait until the app has left the login page (session established). */
/** Sidebar modules fold; specs that navigate by menu start with every module open. */
export const NAV_GROUPS = ["Overview", "SOC Operations", "Threat Intelligence", "AI Intelligence", "Security Automation", "Integrations", "Administration"]

export async function openAllNavGroups(page: Page) {
  await page.addInitScript((groups) => {
    try {
      if (!localStorage.getItem("vexora.nav.open")) localStorage.setItem("vexora.nav.open", JSON.stringify(Object.fromEntries(groups.map((g) => [g, true]))))
    } catch { /* storage unavailable */ }
  }, NAV_GROUPS)
}

export async function login(page: Page, identifier: string, password: string, opts: { navOpen?: boolean } = {}) {
  if (opts.navOpen !== false) await openAllNavGroups(page)
  await submitLogin(page, identifier, password)
  await page.waitForURL((url) => !url.pathname.startsWith("/login"))
  // sign-in resets the sidebar to its defaults; specs that navigate by menu open every module
  if (opts.navOpen !== false) {
    await page.evaluate((groups) => {
      localStorage.setItem("vexora.nav.open", JSON.stringify(Object.fromEntries(groups.map((g) => [g, true]))))
      window.dispatchEvent(new Event("vexora-nav-open"))
    }, NAV_GROUPS)
  }
}

/** Sign in where an MFA challenge is expected (stays on /login). */
export async function loginExpectMfa(page: Page, identifier: string, password: string) {
  await submitLogin(page, identifier, password)
  await expect(page.getByRole("heading", { name: "Verify it's you" })).toBeVisible()
}

/** API client authenticated as the E2E admin (cookie + CSRF header). */
export async function adminApi(baseURL: string): Promise<APIRequestContext & { csrf: string }> {
  requireAdmin()
  const ctx = await request.newContext({ baseURL })
  const r = await ctx.post("/api/v1/auth/login", { data: { identifier: ADMIN.email, password: ADMIN.password } })
  expect(r.status(), await r.text()).toBe(200)
  const state = await ctx.storageState()
  const csrf = state.cookies.find((c) => c.name === "vexora_csrf")?.value ?? ""
  return Object.assign(ctx, { csrf })
}

export async function createUser(
  api: APIRequestContext & { csrf: string },
  roleKeys: string[],
): Promise<{ id: string; email: string; username: string; password: string }> {
  const roles = (await (await api.get("/api/v1/roles")).json()) as { id: string; key: string }[]
  const tag = uid()
  const body = {
    email: `e2e-${tag}@test.vexora.invalid`,
    username: `e2e_${tag}`,
    full_name: `E2E User ${tag}`,
    role_ids: roles.filter((r) => roleKeys.includes(r.key)).map((r) => r.id),
  }
  const r = await api.post("/api/v1/users", { data: body, headers: { "X-CSRF-Token": api.csrf } })
  expect(r.status(), await r.text()).toBe(201)
  const json = await r.json()
  return { id: json.user.id, email: body.email, username: body.username, password: json.temporary_password }
}

/** Complete the forced password change shown after first sign-in. */
export async function completePasswordChange(page: Page, current: string): Promise<string> {
  const next = `E2e-New-Pass-${uid()}!`
  await expect(page.getByRole("heading", { name: "Set a new password" })).toBeVisible()
  await page.getByLabel("Current password").fill(current)
  await page.getByLabel("New password", { exact: true }).fill(next)
  await page.getByLabel("Confirm new password").fill(next)
  await page.getByRole("button", { name: "Set password and continue" }).click()
  await expect(page.getByRole("heading", { name: "Set a new password" })).toHaveCount(0)
  return next
}

// --- RFC 6238 TOTP (SHA-1, 6 digits, 30 s) -----------------------------------

function base32Decode(input: string): Buffer {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
  const clean = input.replace(/[\s=]/g, "").toUpperCase()
  let bits = ""
  for (const ch of clean) bits += alphabet.indexOf(ch).toString(2).padStart(5, "0")
  const bytes: number[] = []
  for (let i = 0; i + 8 <= bits.length; i += 8) bytes.push(parseInt(bits.slice(i, i + 8), 2))
  return Buffer.from(bytes)
}

export function totp(secret: string, offsetSteps = 0): string {
  const counter = Math.floor(Date.now() / 1000 / 30) + offsetSteps
  const buf = Buffer.alloc(8)
  buf.writeBigUInt64BE(BigInt(counter))
  const hmac = createHmac("sha1", base32Decode(secret)).update(buf).digest()
  const offset = hmac[hmac.length - 1]! & 0x0f
  const code = (hmac.readUInt32BE(offset) & 0x7fffffff) % 1_000_000
  return code.toString().padStart(6, "0")
}

/**
 * Live platform state, so tests assert what is actually true on this instance
 * (e.g. a real SIEM connector or AI provider may be configured).
 */
/** hasConnector: a SIEM connector exists (alerts depend on it; threat-intel feeds do not count). */
export async function platformState(baseURL: string): Promise<{ hasConnector: boolean; telemetry: boolean; llm: boolean }> {
  const api = await adminApi(baseURL)
  const status = (await (await api.get("/api/v1/orchestrator/status")).json()) as { dependencies: { key: string; available: boolean }[] }
  const connectors = (await (await api.get("/api/v1/integrations/connectors")).json()) as { kind: string }[]
  await api.dispose()
  const dep = (k: string) => status.dependencies.find((d) => d.key === k)?.available ?? false
  return { hasConnector: connectors.some((c) => c.kind === "siem"), telemetry: dep("telemetry"), llm: dep("llm") }
}