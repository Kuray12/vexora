import { expect, test } from "@playwright/test"

import { ADMIN, adminApi, completePasswordChange, createUser, login, requireAdmin } from "./helpers"

// No real model is contacted: the connection test below targets a non-existent
// host, so the provider check fails before any data is sent.
test.beforeAll(() => requireAdmin())

test("LLM providers page: kinds, test before save, honest inactive state", async ({ page }) => {
  await login(page, ADMIN.email, ADMIN.password)
  await page.getByRole("navigation", { name: "Main navigation" }).getByRole("link", { name: "LLM Providers" }).click()
  await expect(page.getByRole("heading", { name: "LLM Providers", exact: true })).toBeVisible()
  for (const t of ["Providers", "Routing", "Token usage", "Prompt caching", "Activity"]) {
    await expect(page.getByRole("tab", { name: t })).toBeVisible()
  }
  await page.getByRole("button", { name: "Connect provider" }).click()
  const kinds = page.getByTestId("provider-kinds")
  for (const k of ["Anthropic Claude", "OpenAI-compatible API", "Ollama (local)"]) {
    await expect(kinds.getByText(k, { exact: true })).toBeVisible()
  }

  await page.getByTestId("kind-ollama").getByRole("button", { name: "Connect" }).click()
  const dialog = page.getByRole("dialog")
  await expect(dialog.getByRole("heading", { name: "Connect Ollama (local)" })).toBeVisible()
  // Local model: masking defaults to off (data stays on-premises).
  await expect(dialog.getByRole("switch", { name: "Mask entity values before sending" })).not.toBeChecked()
  await dialog.getByLabel("Ollama URL").fill("http://no-such-llm.invalid:11434")
  await dialog.getByLabel("Model").fill("llama3.1:8b")
  await dialog.getByRole("button", { name: "Test connection" }).click()
  const result = dialog.getByTestId("draft-test-result")
  await expect(result).toContainText("Connection test failed")
  await expect(result).toContainText("Ollama reachable")
  await expect(result).toContainText("Nothing has been saved yet")
  await dialog.getByRole("button", { name: "Cancel" }).click()

  // Cloud provider: masking defaults to on, API key is required.
  await page.getByRole("button", { name: "Connect provider" }).click()
  await page.getByTestId("kind-anthropic").getByRole("button", { name: "Connect" }).click()
  await expect(page.getByRole("dialog").getByRole("switch", { name: "Mask entity values before sending" })).toBeChecked()
  await expect(page.getByRole("dialog").getByLabel("Model")).toHaveValue("claude-opus-5-5")
})

test("L1 analyst cannot manage AI providers", async ({ page, baseURL }) => {
  const api = await adminApi(baseURL!)
  const l1 = await createUser(api, ["soc_analyst_l1"])
  await api.dispose()
  await login(page, l1.username, l1.password)
  await completePasswordChange(page, l1.password)
  const nav = page.getByRole("navigation", { name: "Main navigation" })
  await expect(nav.getByRole("link", { name: "AI SOC Orchestrator" })).toBeVisible()
  await expect(nav.getByRole("link", { name: "LLM Providers" })).toHaveCount(0)
})
