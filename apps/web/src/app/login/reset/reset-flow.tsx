"use client"

import Link from "next/link"
import { CheckCircle2, Eye, EyeOff, KeyRound, Loader2 } from "lucide-react"
import { useState, useSyncExternalStore, type FormEvent } from "react"

import { AuthLayout } from "@/components/auth/auth-layout"
import { Field, FormError } from "@/components/auth/form-bits"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { api, errorLines } from "@/lib/api"

/**
 * The token arrives in the URL fragment (`#token=…`), so it is never sent to the server in a
 * request line, written to access logs or leaked through the Referer header. It is removed from
 * the address bar as soon as it is read.
 */
let captured: string | null | undefined

function readToken(): string | null {
  if (captured === undefined) {
    const t = new URLSearchParams(window.location.hash.replace(/^#/, "")).get("token")
    captured = t && /^[A-Za-z0-9_-]{20,200}$/.test(t) ? t : null
    if (t) window.history.replaceState(null, "", window.location.pathname)
  }
  return captured
}

const noSubscribe = () => () => {}

export function ResetFlow() {
  // undefined while server-rendering; the fragment is read once in the browser
  const token = useSyncExternalStore(noSubscribe, readToken, () => undefined)
  const [password, setPassword] = useState("")
  const [confirm, setConfirm] = useState("")
  const [show, setShow] = useState(false)
  const [busy, setBusy] = useState(false)
  const [errors, setErrors] = useState<string[] | null>(null)
  const [done, setDone] = useState(false)

  async function submit(e: FormEvent) {
    e.preventDefault()
    if (password !== confirm) {
      setErrors(["The two passwords do not match."])
      return
    }
    setBusy(true)
    setErrors(null)
    try {
      await api("/auth/password/reset", { method: "POST", body: { token, new_password: password } })
      setDone(true)
      setPassword("")
      setConfirm("")
    } catch (err) {
      setErrors(errorLines(err))
    } finally {
      setBusy(false)
    }
  }

  return (
    <AuthLayout>
      <div className="flex flex-col gap-6">
        <div>
          <div className="mb-3 flex size-9 items-center justify-center rounded-md border bg-muted">
            {done ? <CheckCircle2 className="size-4 text-primary" aria-hidden /> : <KeyRound className="size-4 text-primary" aria-hidden />}
          </div>
          <h2 className="text-xl font-semibold tracking-tight">{done ? "Password changed" : "Choose a new password"}</h2>
          <p className="mt-1 text-sm text-muted-foreground">
            {done
              ? "All your sessions were signed out. Sign in with the new password; MFA still applies."
              : "The link works once and expires 30 minutes after it was sent."}
          </p>
        </div>
        {done ? (
          <Button asChild className="h-10 font-semibold"><Link href="/login">Go to sign in</Link></Button>
        ) : token === null ? (
          <>
            <FormError lines={["This reset link is incomplete or invalid. Request a new one from the sign-in page."]} />
            <Button asChild variant="outline" className="h-10"><Link href="/login">Back to sign in</Link></Button>
          </>
        ) : (
          <form onSubmit={submit} className="flex flex-col gap-4">
            <Field id="new-password" label="New password" hint="At least 12 characters. Long passphrases are best.">
              <div className="relative">
                <Input id="new-password" type={show ? "text" : "password"} autoComplete="new-password" required
                  className="h-10 bg-background pr-10" value={password} onChange={(e) => setPassword(e.target.value)} />
                <button type="button" onClick={() => setShow((v) => !v)} aria-label={show ? "Hide password" : "Show password"}
                  className="absolute inset-y-0 right-0 flex w-10 items-center justify-center text-muted-foreground hover:text-foreground">
                  {show ? <EyeOff className="size-4" /> : <Eye className="size-4" />}
                </button>
              </div>
            </Field>
            <Field id="confirm-password" label="Repeat the new password">
              <Input id="confirm-password" type={show ? "text" : "password"} autoComplete="new-password" required
                className="h-10 bg-background" value={confirm} onChange={(e) => setConfirm(e.target.value)} />
            </Field>
            <FormError lines={errors} />
            <Button type="submit" disabled={busy || !token || !password || !confirm} className="h-10 font-semibold shadow-sm">
              {busy && <Loader2 className="size-4 animate-spin" />} Set new password
            </Button>
            <Link href="/login" className="text-center text-xs text-muted-foreground hover:text-foreground">Back to sign in</Link>
          </form>
        )}
      </div>
    </AuthLayout>
  )
}
