"use client"

import type { ConnectorKind } from "@/lib/integrations"

import { useQuery } from "@tanstack/react-query"

import { Field } from "@/components/auth/form-bits"
import { Input } from "@/components/ui/input"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Textarea } from "@/components/ui/textarea"
import { api } from "@/lib/api"
import type { VendorField, VendorSpec } from "@/lib/integrations"
import { cn } from "@/lib/utils"

export function useVendors(kind: ConnectorKind = "siem") {
  return useQuery({
    queryKey: ["integration-vendors", kind],
    queryFn: () => api<VendorSpec[]>("/integrations/vendors", { query: { kind } }),
    staleTime: 5 * 60_000,
  })
}

export type FieldValues = Record<string, string>

export function initialValues(fields: VendorField[]): FieldValues {
  return Object.fromEntries(fields.map((f) => [f.key, f.default == null ? (f.type === "url" ? "https://" : "") : String(f.default)]))
}

/** Split form values into the API's {config, credentials, connector} parts; blanks are omitted. */
export function splitValues(fields: VendorField[], values: FieldValues) {
  const out = { config: {} as Record<string, unknown>, credentials: {} as Record<string, unknown>, connector: {} as Record<string, unknown> }
  for (const f of fields) {
    const raw = (values[f.key] ?? "").trim()
    if (raw === "" || (f.type === "url" && raw === "https://")) continue
    out[f.target][f.key] = f.type === "number" ? Number(raw) : raw
  }
  return out
}

const SEVERITY_LABEL: Record<string, string> = { none: "Never" }

/** Renders vendor form fields from the backend spec (no vendor-specific UI code). */
export function VendorFields({ fields, values, onChange, idPrefix, wide }: {
  fields: VendorField[]; values: FieldValues; onChange: (key: string, value: string) => void; idPrefix: string; wide?: boolean
}) {
  return (
    <div className={cn("grid gap-3", wide && "sm:grid-cols-2")}>
      {fields.map((f) => {
        const id = `${idPrefix}-${f.key}`
        const v = values[f.key] ?? ""
        const full = !wide || f.type === "url" || f.type === "textarea" || f.type === "select"
        return (
          <Field key={f.key} id={id} label={f.label + (f.required ? "" : " (optional)")} hint={f.help ?? undefined}
            className={cn(wide && full && "sm:col-span-2")}>
            {f.type === "select" ? (
              <Select value={v} onValueChange={(x) => onChange(f.key, x)}>
                <SelectTrigger id={id} className="w-full"><SelectValue /></SelectTrigger>
                <SelectContent>
                  {(f.options ?? []).map((o) => <SelectItem key={o} value={o}>{f.option_labels?.[o] ?? SEVERITY_LABEL[o] ?? o}</SelectItem>)}
                </SelectContent>
              </Select>
            ) : f.type === "textarea" ? (
              <Textarea id={id} rows={3} className="font-mono text-[11px]" placeholder={f.placeholder ?? "-----BEGIN CERTIFICATE-----"}
                value={v} onChange={(e) => onChange(f.key, e.target.value)} />
            ) : (
              <Input id={id} required={f.required}
                type={f.type === "password" ? "password" : f.type === "number" ? "number" : "text"}
                autoComplete={f.type === "password" ? "new-password" : "off"}
                className={cn((f.type === "url" || f.key.endsWith("_id") || f.key.includes("index")) && "font-mono")}
                placeholder={f.placeholder ?? undefined} value={v} onChange={(e) => onChange(f.key, e.target.value)} />
            )}
          </Field>
        )
      })}
    </div>
  )
}
