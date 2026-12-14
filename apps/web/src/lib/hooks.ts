"use client"

import { useEffect, useState } from "react"
import { toast } from "sonner"

import { ApiError, errorLines } from "@/lib/api"

export function useDebounced<T>(value: T, delay = 300): T {
  const [v, setV] = useState(value)
  useEffect(() => {
    const t = setTimeout(() => setV(value), delay)
    return () => clearTimeout(t)
  }, [value, delay])
  return v
}

/** Toast a server error with its message (and request id for support). */
export function toastError(err: unknown, fallback = "Action failed") {
  const lines = errorLines(err)
  toast.error(lines[0] ?? fallback, {
    description: err instanceof ApiError && err.requestId ? `Request ${err.requestId}` : undefined,
  })
}
