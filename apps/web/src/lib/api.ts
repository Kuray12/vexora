/**
 * Thin client for the VEXORA API.
 *
 * - Same-origin requests only (the gateway serves UI and API on one origin), so
 *   the HttpOnly session cookie is sent automatically.
 * - State-changing requests carry the CSRF token from the `vexora_csrf` cookie.
 * - Errors are normalised into ApiError using the backend error envelope.
 */

const UNSAFE = new Set(["POST", "PUT", "PATCH", "DELETE"])

export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    message: string,
    public details?: unknown,
    public requestId?: string,
  ) {
    super(message)
    this.name = "ApiError"
  }
}

function readCookie(name: string): string | undefined {
  if (typeof document === "undefined") return undefined
  const prefix = `${name}=`
  for (const part of document.cookie.split("; ")) {
    if (part.startsWith(prefix)) return decodeURIComponent(part.slice(prefix.length))
  }
  return undefined
}

type Query = Record<string, string | number | boolean | string[] | undefined | null>

export async function api<T = unknown>(
  path: string,
  init: { method?: string; body?: unknown; query?: Query; signal?: AbortSignal } = {},
): Promise<T> {
  const method = (init.method ?? "GET").toUpperCase()
  const headers: Record<string, string> = { Accept: "application/json" }
  const form = typeof FormData !== "undefined" && init.body instanceof FormData
  if (init.body !== undefined && !form) headers["Content-Type"] = "application/json"
  if (UNSAFE.has(method)) {
    const csrf = readCookie("vexora_csrf")
    if (csrf) headers["X-CSRF-Token"] = csrf
  }
  let url = `/api/v1${path}`
  if (init.query) {
    const qs = new URLSearchParams()
    for (const [k, v] of Object.entries(init.query)) {
      if (Array.isArray(v)) v.forEach((x) => qs.append(k, x))
      else if (v !== undefined && v !== null && v !== "") qs.set(k, String(v))
    }
    const s = qs.toString()
    if (s) url += `?${s}`
  }

  let res: Response
  try {
    res = await fetch(url, {
      method,
      headers,
      credentials: "same-origin",
      cache: "no-store",
      body: form ? (init.body as FormData) : init.body !== undefined ? JSON.stringify(init.body) : undefined,
      signal: init.signal,
    })
  } catch {
    throw new ApiError(0, "network_error", "The VEXORA API is unreachable.")
  }

  if (res.status === 204) return undefined as T
  const text = await res.text()
  let data: unknown = undefined
  if (text) {
    try {
      data = JSON.parse(text)
    } catch {
      data = undefined
    }
  }
  if (!res.ok) {
    const err = (data as { error?: { code?: string; message?: string; details?: unknown; request_id?: string } })
      ?.error
    throw new ApiError(
      res.status,
      err?.code ?? "http_error",
      err?.message ?? `Request failed (${res.status}).`,
      err?.details,
      err?.request_id,
    )
  }
  return data as T
}

/** Extract human-readable lines from a validation / policy error. */
export function errorLines(err: unknown): string[] {
  if (!(err instanceof ApiError)) return ["Unexpected error."]
  const d = err.details as { problems?: string[] } | Array<{ loc: string[]; message: string }> | undefined
  if (d && !Array.isArray(d) && Array.isArray(d.problems)) return d.problems
  if (Array.isArray(d)) {
    return d.map((x) => `${x.loc.filter((p) => p !== "body").join(".")}: ${x.message}`)
  }
  return [err.message]
}

/** Same-origin URL for browser downloads (session cookie; GET needs no CSRF token). */
export function apiUrl(path: string, query: Record<string, string> = {}): string {
  const qs = new URLSearchParams(query).toString()
  return `/api/v1${path}${qs ? `?${qs}` : ""}`
}
