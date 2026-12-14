"use client"

import { useMutation, useQueryClient } from "@tanstack/react-query"
import { useRouter } from "next/navigation"
import { CheckCircle2, ChevronDown, Loader2, PlugZap, ShieldCheck, XCircle } from "lucide-react"
import { useState, type FormEvent } from "react"
import { toast } from "sonner"

import { Field, FormError } from "@/components/auth/form-bits"
import { initialValues, splitValues, VendorFields, type FieldValues } from "@/components/integrations/vendor-fields"
import { Button } from "@/components/ui/button"
import {
  Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle,
} from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { api, errorLines } from "@/lib/api"
import type { Connector, ConnectorTestResult, VendorSpec } from "@/lib/integrations"
import { cn } from "@/lib/utils"

/**
 * Connect form rendered from the vendor spec: a few required fields, the rest
 * under Advanced. On-prem endpoints get their certificate pinned on save.
 * Render with a `key` per vendor so the form state starts fresh.
 */
export function ConnectorFormDialog({ vendor, open, onOpenChange }: {
  vendor: VendorSpec; open: boolean; onOpenChange: (o: boolean) => void
}) {
  const qc = useQueryClient()
  const router = useRouter()
  const [name, setName] = useState(vendor.label)
  const [values, setValues] = useState<FieldValues>(() => initialValues(vendor.fields))
  const [advanced, setAdvanced] = useState(false)
  const [errors, setErrors] = useState<string[] | null>(null)
  const main = vendor.fields.filter((f) => !f.advanced)
  const extra = vendor.fields.filter((f) => f.advanced)
  // Result of testing the current (unsaved) values; cleared whenever a field changes.
  const [draft, setDraft] = useState<DraftResult | null>(null)
  const set = (k: string, v: string) => { setValues((s) => ({ ...s, [k]: v })); setDraft(null) }

  const testDraft = useMutation({
    mutationFn: () => {
      const parts = splitValues(vendor.fields, values)
      return api<DraftResult>("/integrations/connector-tests", {
        method: "POST",
        body: { vendor: vendor.vendor, product: vendor.product, config: parts.config, credentials: parts.credentials },
      })
    },
    onMutate: () => { setErrors(null); setDraft(null) },
    onSuccess: (r) => setDraft(r),
    onError: (e) => setErrors(errorLines(e)),
  })

  const create = useMutation({
    mutationFn: async () => {
      const parts = splitValues(vendor.fields, values)
      // Save exactly the certificate that was just tested (not a new first-use pin).
      const pin = draft?.pinned_sha256 && !parts.config.ca_pem
        ? { pinned_sha256: draft.pinned_sha256, trusted_certificate: draft.trusted_certificate } : {}
      const saved = await api<Connector>("/integrations/connectors", {
        method: "POST",
        body: {
          name, vendor: vendor.vendor, product: vendor.product,
          config: { ...parts.config, ...pin }, credentials: parts.credentials, ...parts.connector,
        },
      })
      // A passing pre-save test is repeated server-side on the stored connector, so
      // "validated" always reflects a test of what was actually saved.
      if (draft?.ok) await api(`/integrations/connectors/${saved.id}/test`, { method: "POST" }).catch(() => undefined)
      return saved
    },
    onSuccess: (c) => {
      // Drop secrets from memory as soon as they are stored server-side.
      setValues((s) => Object.fromEntries(Object.entries(s).map(([k, v]) =>
        [k, vendor.fields.find((f) => f.key === k)?.target === "credentials" ? "" : v])))
      void qc.invalidateQueries({ queryKey: ["connectors"] })
      toast.success(draft?.ok
        ? "Connector saved and tested. Review the result, then enable sync."
        : vendor.endpoint
          ? "Connector saved. Check the pinned certificate, then run a connection test."
          : "Connector saved. Run a connection test to validate it.")
      onOpenChange(false)
      router.push(`/integrations/siem/${c.id}`)
    },
    onError: (e) => setErrors(errorLines(e)),
  })

  function submit(e: FormEvent) {
    e.preventDefault()
    setErrors(null)
    create.mutate()
  }

  return (
    <Dialog open={open} onOpenChange={(o) => !create.isPending && onOpenChange(o)}>
      <DialogContent className="max-h-[92svh] overflow-y-auto sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>Connect {vendor.label}</DialogTitle>
          <DialogDescription>{vendor.description} Secrets are encrypted and never shown again.</DialogDescription>
        </DialogHeader>
        <form id="connector-form" onSubmit={submit} className="flex flex-col gap-4">
          <Field id="cn-name" label="Connector name"><Input id="cn-name" required minLength={3} value={name} onChange={(e) => setName(e.target.value)} /></Field>
          <VendorFields fields={main} values={values} onChange={set} idPrefix="cn" />
          <p className="flex gap-2 rounded-md border bg-muted/50 px-3 py-2 text-xs text-muted-foreground">
            <ShieldCheck className="mt-0.5 size-3.5 shrink-0 text-primary" />
            {vendor.endpoint ? (
              <span>On save, VEXORA retrieves the server&apos;s certificate (no credentials sent) and pins its fingerprint.
                Every later connection must present the same certificate before credentials are sent.</span>
            ) : (
              <span>Connects to the {vendor.label} cloud API over TLS verified by the system trust store. Read-only access.</span>
            )}
          </p>
          {vendor.setup.length > 0 && (
            <div className="rounded-md border px-3 py-2 text-xs">
              <p className="font-medium">Before you connect</p>
              <ol className="mt-1 list-decimal space-y-0.5 pl-4 text-muted-foreground">{vendor.setup.map((s) => <li key={s}>{s}</li>)}</ol>
            </div>
          )}

          <button type="button" onClick={() => setAdvanced((a) => !a)} aria-expanded={advanced}
            className="flex items-center gap-1 self-start text-xs text-primary hover:underline">
            <ChevronDown className={cn("size-3.5 transition-transform", advanced && "rotate-180")} /> Advanced settings
          </button>
          {advanced && (
            <div className="rounded-md border p-3"><VendorFields fields={extra} values={values} onChange={set} idPrefix="cn" wide /></div>
          )}
          {draft && <DraftChecks result={draft} />}
          <FormError lines={errors} />
        </form>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)} disabled={create.isPending}>Cancel</Button>
          <Button type="button" variant="outline" onClick={() => {
            const form = document.getElementById("connector-form") as HTMLFormElement | null
            if (form && !form.reportValidity()) return
            testDraft.mutate()
          }} disabled={testDraft.isPending || create.isPending}>
            {testDraft.isPending ? <Loader2 className="size-4 animate-spin" /> : <PlugZap className="size-4" />} Test connection
          </Button>
          <Button type="submit" form="connector-form" disabled={create.isPending || testDraft.isPending}>
            {create.isPending && <Loader2 className="size-4 animate-spin" />} Save connector
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

type DraftResult = ConnectorTestResult & {
  pinned_sha256: string | null
  trusted_certificate: Record<string, unknown> | null
}

function DraftChecks({ result }: { result: DraftResult }) {
  return (
    <div className="rounded-md border p-3" data-testid="draft-test-result" role="status">
      <p className={cn("text-sm font-medium", result.ok ? "text-sev-low" : "text-sev-critical")}>
        {result.ok ? "Connection test passed" : "Connection test failed"}
        {result.version && <span className="ml-1 font-normal text-muted-foreground">· version {result.version}</span>}
      </p>
      <ul className="mt-2 flex flex-col gap-1.5">
        {result.checks.map((ch) => (
          <li key={ch.key} className="flex items-start gap-2 text-xs">
            {ch.ok ? <CheckCircle2 className="mt-0.5 size-3.5 shrink-0 text-sev-low" /> : <XCircle className="mt-0.5 size-3.5 shrink-0 text-sev-critical" />}
            <span className="min-w-0"><span className="font-medium">{ch.label}</span>: <span className="break-words text-muted-foreground">{ch.detail}</span></span>
          </li>
        ))}
      </ul>
      {result.pinned_sha256 && (
        <p className="mt-2 text-[11px] text-muted-foreground">Certificate SHA-256 (saved with the connector):
          <code className="mt-0.5 block font-mono break-all">{result.pinned_sha256}</code></p>
      )}
      <p className="mt-2 text-[11px] text-subtle">Nothing has been saved yet. {result.ok ? "Saving repeats this test on the stored connector." : "Fix the values and test again, or save and fix later."}</p>
    </div>
  )
}