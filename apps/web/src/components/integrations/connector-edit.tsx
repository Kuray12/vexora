"use client"

import { useMutation, useQueryClient } from "@tanstack/react-query"
import { useState, type FormEvent } from "react"
import { AlertTriangle, Loader2, Lock, LockOpen, Trash2 } from "lucide-react"
import { toast } from "sonner"

import { Field, FormError } from "@/components/auth/form-bits"
import { VendorFields, type FieldValues } from "@/components/integrations/vendor-fields"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { api, errorLines } from "@/lib/api"
import type { Connector, VendorSpec } from "@/lib/integrations"

type Step = "confirm" | "name" | "edit"

/** Fields that decide where the stored secret is sent. The server refuses to change them
 *  unless the credentials are re-entered in the same request. */
const ENDPOINT_KEYS = new Set(["url", "base_url", "endpoint_url", "host", "port", "server_name", "ca_pem", "pinned_sha256"])

/** Current values for the form: configuration and connector fields prefilled, secrets left blank. */
function current(spec: VendorSpec, c: Connector): FieldValues {
  const out: FieldValues = {}
  for (const f of spec.fields) {
    if (f.target === "credentials") out[f.key] = ""
    else if (f.target === "connector") out[f.key] = f.key === "sync_interval_seconds" ? String(c.sync_interval_seconds) : ""
    else {
      const v = (c.config as Record<string, unknown>)[f.key]
      out[f.key] = v == null ? "" : typeof v === "object" ? "" : String(v)
    }
  }
  return out
}

/** "Edit" behind a lock: confirm, retype the connector name, then edit. The server checks the name too. */
export function EditConnectorButton({ c, spec, size = "sm", variant = "outline" }: {
  c: Connector; spec: VendorSpec; size?: "sm" | "default"; variant?: "outline" | "ghost"
}) {
  const [open, setOpen] = useState(false)
  return (
    <>
      <Button size={size} variant={variant} onClick={() => setOpen(true)} data-testid={`edit-${c.id}`}>
        <Lock className="size-3.5" /> Edit
      </Button>
      {open && <EditConnectorDialog c={c} spec={spec} onClose={() => setOpen(false)} />}
    </>
  )
}

function EditConnectorDialog({ c, spec, onClose }: { c: Connector; spec: VendorSpec; onClose: () => void }) {
  const qc = useQueryClient()
  const [step, setStep] = useState<Step>("confirm")
  const [typed, setTyped] = useState("")
  const [name, setName] = useState(c.name)
  const [values, setValues] = useState<FieldValues>(() => current(spec, c))
  const [errors, setErrors] = useState<string[] | null>(null)
  const config = spec.fields.filter((f) => f.target === "config")
  const basic = config.filter((f) => !f.advanced)
  const advanced = config.filter((f) => f.advanced)
  const creds = spec.fields.filter((f) => f.target === "credentials")
  const conn = spec.fields.filter((f) => f.target === "connector")
  const [initial] = useState<FieldValues>(() => current(spec, c))
  const endpointChanged = config
    .filter((f) => ENDPOINT_KEYS.has(f.key))
    .filter((f) => (values[f.key] ?? "").trim() !== "" && (values[f.key] ?? "").trim() !== (initial[f.key] ?? "").trim())
    .map((f) => f.label)
  const credsEntered = creds.some((f) => (values[f.key] ?? "").trim() !== "")
  const needsCreds = creds.length > 0 && endpointChanged.length > 0 && !credsEntered

  const save = useMutation({
    mutationFn: () => {
      const body: Record<string, unknown> = { confirm_name: typed.trim() }
      if (name.trim() !== c.name) body.name = name.trim()
      const cfg: Record<string, unknown> = {}
      for (const f of config) {
        const raw = (values[f.key] ?? "").trim()
        // blank = keep the current value (some fields have server defaults that cannot be null)
        if (raw !== "" && !(f.type === "url" && raw === "https://")) cfg[f.key] = f.type === "number" ? Number(raw) : raw
      }
      body.config = cfg
      const cred: Record<string, unknown> = {}
      for (const f of creds) { const raw = (values[f.key] ?? "").trim(); if (raw) cred[f.key] = raw }
      if (Object.keys(cred).length) body.credentials = cred
      const iv = Number(values.sync_interval_seconds)
      if (conn.some((f) => f.key === "sync_interval_seconds") && iv && iv !== c.sync_interval_seconds) body.sync_interval_seconds = iv
      return api<Connector>(`/integrations/connectors/${c.id}`, { method: "PATCH", body })
    },
    onSuccess: (r) => {
      void qc.invalidateQueries({ queryKey: ["connectors"] })
      toast.success(r.enabled || r.validated ? "Configuration saved" : "Configuration saved. The source changed: run a connection test before enabling it again.")
      onClose()
    },
    onError: (e) => setErrors(errorLines(e)),
  })

  const matches = typed.trim() === c.name
  return (
    <Dialog open onOpenChange={(o) => !o && !save.isPending && onClose()}>
      <DialogContent className={step === "edit" ? "max-h-[88vh] overflow-y-auto sm:max-w-2xl" : "sm:max-w-md"}>
        {step === "confirm" && (
          <>
            <DialogHeader>
              <span className="mb-1 flex size-10 items-center justify-center rounded-full border bg-sev-medium/10 text-sev-medium"><Lock className="size-5" /></span>
              <DialogTitle>Unlock configuration of {c.name}?</DialogTitle>
              <DialogDescription>This integration is locked to prevent accidental changes. Editing it can interrupt the data VEXORA receives or the actions it can take.</DialogDescription>
            </DialogHeader>
            <ul className="space-y-1.5 text-xs text-muted-foreground">
              <li className="flex gap-2"><AlertTriangle className="mt-0.5 size-3.5 shrink-0 text-sev-medium" /> Changing the address or index disables the connector until it passes a new connection test.</li>
              <li className="flex gap-2"><AlertTriangle className="mt-0.5 size-3.5 shrink-0 text-sev-medium" /> Every change is recorded in the audit log with the before and after values (secrets excluded).</li>
            </ul>
            <DialogFooter>
              <Button variant="outline" onClick={onClose}>No, keep it locked</Button>
              <Button onClick={() => setStep("name")}>Yes, continue</Button>
            </DialogFooter>
          </>
        )}
        {step === "name" && (
          <form onSubmit={(e: FormEvent) => { e.preventDefault(); if (matches) setStep("edit") }} className="contents">
            <DialogHeader>
              <DialogTitle>Confirm with the connector name</DialogTitle>
              <DialogDescription>Type <b className="font-mono text-foreground">{c.name}</b> to unlock editing.</DialogDescription>
            </DialogHeader>
            <Input autoFocus aria-label="Connector name" autoComplete="off" spellCheck={false} value={typed} onChange={(e) => setTyped(e.target.value)} className="font-mono" placeholder={c.name} />
            {typed && !matches && <p className="text-[11px] text-sev-high">The name does not match (it is case-sensitive).</p>}
            <DialogFooter>
              <Button type="button" variant="outline" onClick={onClose}>Cancel</Button>
              <Button type="submit" disabled={!matches}><LockOpen className="size-3.5" /> Unlock</Button>
            </DialogFooter>
          </form>
        )}
        {step === "edit" && (
          <form
            onSubmit={(e: FormEvent) => {
              e.preventDefault()
              if (needsCreds) {
                setErrors([`Re-enter the credentials: changing ${endpointChanged.join(", ")} requires them. Stored credentials are never sent to a new endpoint.`])
                return
              }
              setErrors(null)
              save.mutate()
            }}
            className="contents"
          >
            <DialogHeader>
              <DialogTitle className="flex items-center gap-2"><LockOpen className="size-4 text-sev-medium" /> Edit {c.name}</DialogTitle>
              <DialogDescription>Unlocked for this dialog only. Run a connection test after saving.</DialogDescription>
            </DialogHeader>
            <Field id="ed-name" label="Connector name"><Input id="ed-name" required minLength={3} value={name} onChange={(e) => setName(e.target.value)} /></Field>
            <VendorFields fields={basic} values={values} onChange={(k, v) => setValues((s) => ({ ...s, [k]: v }))} idPrefix="ed" wide />
            {conn.length > 0 && <VendorFields fields={conn} values={values} onChange={(k, v) => setValues((s) => ({ ...s, [k]: v }))} idPrefix="ed" wide />}
            {advanced.length > 0 && (
              <details className="rounded-md border px-3 py-2">
                <summary className="cursor-pointer text-xs font-medium">Advanced settings</summary>
                <div className="mt-3"><VendorFields fields={advanced} values={values} onChange={(k, v) => setValues((s) => ({ ...s, [k]: v }))} idPrefix="ed" wide /></div>
              </details>
            )}
            {creds.length > 0 && (
              <div className="rounded-md border px-3 py-2">
                <p className="text-xs font-medium">Credentials</p>
                <p className="mb-2 text-[11px] text-muted-foreground">Stored encrypted and never shown. Leave blank to keep the current ones; fill all to replace them. Changing the address, port, TLS server name, CA or pin requires re-entering them.</p>
                {needsCreds && <p className="mb-2 text-[11px] text-sev-high">You changed {endpointChanged.join(", ")}: re-enter the credentials to save.</p>}
                <VendorFields fields={creds.map((f) => ({ ...f, required: false }))} values={values} onChange={(k, v) => setValues((s) => ({ ...s, [k]: v }))} idPrefix="ed" wide />
              </div>
            )}
            <FormError lines={errors} />
            <DialogFooter>
              <Button type="button" variant="outline" onClick={onClose} disabled={save.isPending}>Cancel</Button>
              <Button type="submit" disabled={save.isPending}>{save.isPending && <Loader2 className="size-4 animate-spin" />} Save changes</Button>
            </DialogFooter>
          </form>
        )}
      </DialogContent>
    </Dialog>
  )
}

/** "Delete" behind the same lock as Edit: confirm, retype the connector name, then delete. The server checks the name too. */
export function DeleteConnectorButton({ c, onDeleted }: { c: Connector; onDeleted: () => void }) {
  const [open, setOpen] = useState(false)
  return (
    <>
      <Button variant="destructive" onClick={() => setOpen(true)} className="self-start" data-testid={`delete-${c.id}`}>
        <Lock className="size-3.5" /> Delete connector
      </Button>
      {open && <DeleteConnectorDialog c={c} onClose={() => setOpen(false)} onDeleted={onDeleted} />}
    </>
  )
}

function DeleteConnectorDialog({ c, onClose, onDeleted }: { c: Connector; onClose: () => void; onDeleted: () => void }) {
  const qc = useQueryClient()
  const [step, setStep] = useState<"confirm" | "name">("confirm")
  const [typed, setTyped] = useState("")
  const [errors, setErrors] = useState<string[] | null>(null)
  const matches = typed.trim() === c.name
  const del = useMutation({
    mutationFn: () => api(`/integrations/connectors/${c.id}?${new URLSearchParams({ confirm_name: typed.trim() }).toString()}`, { method: "DELETE" }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["connectors"] })
      toast.success(`${c.name} deleted`)
      onClose()
      onDeleted()
    },
    onError: (e) => setErrors(errorLines(e)),
  })
  return (
    <Dialog open onOpenChange={(o) => !o && !del.isPending && onClose()}>
      <DialogContent className="sm:max-w-md">
        {step === "confirm" ? (
          <>
            <DialogHeader>
              <span className="mb-1 flex size-10 items-center justify-center rounded-full border border-destructive/30 bg-destructive/10 text-destructive"><Lock className="size-5" /></span>
              <DialogTitle>Delete {c.name}?</DialogTitle>
              <DialogDescription>This integration is locked to prevent accidental deletion. Deleting it cannot be undone.</DialogDescription>
            </DialogHeader>
            <ul className="space-y-1.5 text-xs text-muted-foreground">
              <li className="flex gap-2"><AlertTriangle className="mt-0.5 size-3.5 shrink-0 text-sev-high" /> Sync and actions through this connector stop, and its stored credentials are deleted.</li>
              <li className="flex gap-2"><AlertTriangle className="mt-0.5 size-3.5 shrink-0 text-sev-high" /> Alerts already ingested are kept as evidence. To pause it instead, disable it.</li>
              <li className="flex gap-2"><AlertTriangle className="mt-0.5 size-3.5 shrink-0 text-sev-high" /> The deletion is recorded in the audit log.</li>
            </ul>
            <DialogFooter>
              <Button variant="outline" onClick={onClose}>No, keep it</Button>
              <Button variant="destructive" onClick={() => setStep("name")}>Yes, continue</Button>
            </DialogFooter>
          </>
        ) : (
          <form onSubmit={(e: FormEvent) => { e.preventDefault(); if (matches) { setErrors(null); del.mutate() } }} className="contents">
            <DialogHeader>
              <DialogTitle>Confirm with the connector name</DialogTitle>
              <DialogDescription>Type <b className="font-mono text-foreground">{c.name}</b> to delete it.</DialogDescription>
            </DialogHeader>
            <Input autoFocus aria-label="Connector name" autoComplete="off" spellCheck={false} value={typed} onChange={(e) => setTyped(e.target.value)} className="font-mono" placeholder={c.name} />
            {typed && !matches && <p className="text-[11px] text-sev-high">The name does not match (it is case-sensitive).</p>}
            <FormError lines={errors} />
            <DialogFooter>
              <Button type="button" variant="outline" onClick={onClose} disabled={del.isPending}>Cancel</Button>
              <Button type="submit" variant="destructive" disabled={!matches || del.isPending}>
                {del.isPending ? <Loader2 className="size-4 animate-spin" /> : <Trash2 className="size-3.5" />} Delete connector
              </Button>
            </DialogFooter>
          </form>
        )}
      </DialogContent>
    </Dialog>
  )
}
