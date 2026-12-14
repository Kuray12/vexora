"use client"

import { Loader2 } from "lucide-react"
import { useState, type FormEvent } from "react"

import { Field, FormError } from "@/components/auth/form-bits"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { api, errorLines } from "@/lib/api"

export function PasswordChangeForm({ onDone, submitLabel = "Change password" }: {
  onDone: () => void | Promise<void>
  submitLabel?: string
}) {
  const [current, setCurrent] = useState("")
  const [next, setNext] = useState("")
  const [confirm, setConfirm] = useState("")
  const [errors, setErrors] = useState<string[] | null>(null)
  const [busy, setBusy] = useState(false)

  async function submit(e: FormEvent) {
    e.preventDefault()
    if (next !== confirm) {
      setErrors(["The new passwords do not match."])
      return
    }
    setBusy(true)
    setErrors(null)
    try {
      await api("/auth/password", { method: "POST", body: { current_password: current, new_password: next } })
      setCurrent("")
      setNext("")
      setConfirm("")
      await onDone()
    } catch (err) {
      setErrors(errorLines(err))
    } finally {
      setBusy(false)
    }
  }

  return (
    <form onSubmit={submit} className="flex flex-col gap-4">
      <Field id="pw-current" label="Current password">
        <Input id="pw-current" type="password" autoComplete="current-password" required value={current}
          onChange={(e) => setCurrent(e.target.value)} />
      </Field>
      <Field id="pw-new" label="New password"
        hint="At least 12 characters (your organisation may require more). Must not contain your username or e-mail name.">
        <Input id="pw-new" type="password" autoComplete="new-password" required value={next}
          onChange={(e) => setNext(e.target.value)} />
      </Field>
      <Field id="pw-confirm" label="Confirm new password">
        <Input id="pw-confirm" type="password" autoComplete="new-password" required value={confirm}
          onChange={(e) => setConfirm(e.target.value)} />
      </Field>
      <FormError lines={errors} />
      <Button type="submit" disabled={busy} className="h-9">
        {busy && <Loader2 className="size-4 animate-spin" />} {submitLabel}
      </Button>
      <p className="text-[11px] text-subtle">Your other active sessions will be signed out.</p>
    </form>
  )
}
