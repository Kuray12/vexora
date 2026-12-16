"use client"

import { Copy, Loader2 } from "lucide-react"
import QRCode from "qrcode"
import { useState, type FormEvent } from "react"
import { toast } from "sonner"

import { CodeInput, Field, FormError } from "@/components/auth/form-bits"
import { RecoveryCodesList } from "@/components/auth/recovery-codes"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { api, errorLines } from "@/lib/api"

interface SetupResponse {
  secret: string
  otpauth_uri: string
}

/**
 * TOTP enrolment: confirm the current password → generate secret → scan / type → confirm with a
 * code. Local accounts re-enter their password (a stolen session alone cannot enrol an attacker's
 * authenticator); SSO accounts have none, so the API asks for a recent sign-in instead.
 */
export function MfaEnrollment({ onDone, requirePassword }: { onDone: () => void | Promise<void>; requirePassword: boolean }) {
  const [setup, setSetup] = useState<SetupResponse | null>(null)
  const [password, setPassword] = useState("")
  const [qr, setQr] = useState<string | null>(null)
  const [code, setCode] = useState("")
  const [errors, setErrors] = useState<string[] | null>(null)
  const [busy, setBusy] = useState(false)
  const [codes, setCodes] = useState<string[] | null>(null)

  async function start(e?: FormEvent) {
    e?.preventDefault()
    setBusy(true)
    setErrors(null)
    try {
      const s = await api<SetupResponse>("/auth/mfa/setup", { method: "POST", body: requirePassword ? { password } : {} })
      setSetup(s)
      setQr(await QRCode.toDataURL(s.otpauth_uri, { margin: 1, width: 176, errorCorrectionLevel: "M" }))
    } catch (err) {
      setErrors(errorLines(err))
    } finally {
      setBusy(false)
    }
  }

  async function confirm(e: FormEvent) {
    e.preventDefault()
    setBusy(true)
    setErrors(null)
    try {
      const r = await api<{ codes: string[] }>("/auth/mfa/enable", {
        method: "POST",
        body: { code: code.replace(/\s/g, ""), ...(requirePassword ? { password } : {}) },
      })
      setPassword("")
      toast.success("Multi-factor authentication enabled")
      setCodes(r.codes)
    } catch (err) {
      setErrors(errorLines(err))
    } finally {
      setBusy(false)
    }
  }

  if (codes) return <RecoveryCodesList codes={codes} onDone={() => void onDone()} />

  if (!setup) {
    return (
      <form onSubmit={start} className="flex flex-col gap-3">
        <p className="text-sm text-muted-foreground">
          Use an authenticator app (for example Microsoft Authenticator, Google Authenticator or a
          hardware-backed TOTP app) to generate 6-digit codes.
        </p>
        {requirePassword ? (
          <Field id="mfa-enroll-pw" label="Current password">
            <Input id="mfa-enroll-pw" type="password" autoComplete="current-password" required className="max-w-sm"
              value={password} onChange={(e) => setPassword(e.target.value)} />
          </Field>
        ) : (
          <p className="text-xs text-muted-foreground">
            You sign in with single sign-on: if you signed in more than 15 minutes ago, sign out and in again first.
          </p>
        )}
        <FormError lines={errors} />
        <Button type="submit" disabled={busy} className="h-9 self-start">
          {busy && <Loader2 className="size-4 animate-spin" />} Set up authenticator
        </Button>
      </form>
    )
  }

  const grouped = setup.secret.match(/.{1,4}/g)?.join(" ") ?? setup.secret
  return (
    <form onSubmit={confirm} className="flex flex-col gap-4">
      <div className="flex flex-col items-start gap-4 sm:flex-row">
        {qr && (
          // eslint-disable-next-line @next/next/no-img-element
          <img src={qr} alt="QR code for authenticator enrolment" className="size-44 rounded-md bg-white p-1" />
        )}
        <div className="min-w-0 space-y-2 text-xs text-muted-foreground">
          <p>1. Scan the QR code with your authenticator app, or enter the key manually.</p>
          <div className="flex items-center gap-1.5">
            <code data-testid="mfa-secret" className="rounded-sm border bg-muted px-2 py-1 font-mono text-[12px] tracking-wide text-foreground break-all">
              {grouped}
            </code>
            <Button type="button" variant="ghost" size="icon-sm" aria-label="Copy key"
              onClick={() => navigator.clipboard?.writeText(setup.secret).then(() => toast.success("Key copied"))}>
              <Copy className="size-3.5" />
            </Button>
          </div>
          <p>2. Enter the 6-digit code it shows to confirm.</p>
        </div>
      </div>
      <Field id="mfa-enroll-code" label="Verification code">
        <CodeInput id="mfa-enroll-code" required value={code} onChange={(e) => setCode(e.target.value)} />
      </Field>
      <FormError lines={errors} />
      <Button type="submit" disabled={busy} className="h-9">
        {busy && <Loader2 className="size-4 animate-spin" />} Confirm and enable
      </Button>
    </form>
  )
}
