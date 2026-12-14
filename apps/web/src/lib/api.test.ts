import { afterEach, describe, expect, it, vi } from "vitest"

import { api, ApiError, apiUrl, errorLines } from "./api"

function respond(status: number, body?: unknown) {
  return new Response(body === undefined ? null : JSON.stringify(body), { status })
}

describe("api client", () => {
  afterEach(() => {
    document.cookie = "vexora_csrf=; expires=Thu, 01 Jan 1970 00:00:00 GMT"
    vi.unstubAllGlobals()
  })

  it("builds the URL with a query string and skips empty values", async () => {
    const fetchMock = vi.fn().mockResolvedValue(respond(200, { ok: true }))
    vi.stubGlobal("fetch", fetchMock)
    const data = await api<{ ok: boolean }>("/alerts", { query: { q: "x y", tag: ["a", "b"], empty: "", none: null } })
    expect(data).toEqual({ ok: true })
    const [url, init] = fetchMock.mock.calls[0]!
    expect(url).toBe("/api/v1/alerts?q=x+y&tag=a&tag=b")
    expect(init.method).toBe("GET")
    expect(init.credentials).toBe("same-origin")
    expect(init.headers["X-CSRF-Token"]).toBeUndefined()
  })

  it("sends the CSRF token and JSON body on state-changing requests", async () => {
    document.cookie = "vexora_csrf=tok%2B1"
    const fetchMock = vi.fn().mockResolvedValue(respond(204))
    vi.stubGlobal("fetch", fetchMock)
    expect(await api("/things", { method: "post", body: { a: 1 } })).toBeUndefined()
    const [, init] = fetchMock.mock.calls[0]!
    expect(init.method).toBe("POST")
    expect(init.headers["X-CSRF-Token"]).toBe("tok+1")
    expect(init.headers["Content-Type"]).toBe("application/json")
    expect(init.body).toBe('{"a":1}')
  })

  it("normalises the error envelope into ApiError", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(
      respond(422, { error: { code: "validation_failed", message: "Bad", details: { problems: ["p1", "p2"] }, request_id: "r1" } }),
    ))
    const err = await api("/x").catch((e: unknown) => e)
    expect(err).toBeInstanceOf(ApiError)
    expect(err).toMatchObject({ status: 422, code: "validation_failed", message: "Bad", requestId: "r1" })
    expect(errorLines(err)).toEqual(["p1", "p2"])
  })

  it("reports network failures and non-JSON errors", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError("offline")))
    await expect(api("/x")).rejects.toMatchObject({ status: 0, code: "network_error" })
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response("<html>", { status: 502 })))
    await expect(api("/x")).rejects.toMatchObject({ status: 502, code: "http_error", message: "Request failed (502)." })
  })

  it("errorLines formats pydantic details and unknown errors", () => {
    const e = new ApiError(422, "validation_failed", "Invalid", [{ loc: ["body", "user", "email"], message: "not an e-mail" }])
    expect(errorLines(e)).toEqual(["user.email: not an e-mail"])
    expect(errorLines(new ApiError(409, "conflict", "Already exists"))).toEqual(["Already exists"])
    expect(errorLines(new Error("boom"))).toEqual(["Unexpected error."])
  })

  it("apiUrl", () => {
    expect(apiUrl("/reports/1/pdf")).toBe("/api/v1/reports/1/pdf")
    expect(apiUrl("/export", { format: "csv" })).toBe("/api/v1/export?format=csv")
  })
})
