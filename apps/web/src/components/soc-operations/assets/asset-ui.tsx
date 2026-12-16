"use client"

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import Link from "next/link"
import { Loader2 } from "lucide-react"
import { useState } from "react"
import { toast } from "sonner"

import { FormError } from "@/components/auth/form-bits"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Textarea } from "@/components/ui/textarea"
import { api, errorLines } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import { CRIT_DOT, CRIT_TEXT, CRITICALITIES, ENVIRONMENTS, type Asset, type Criticality } from "@/lib/assets"
import { cn } from "@/lib/utils"

export function CriticalityLabel({ value }: { value: Criticality | null }) {
  if (!value) return <span className="text-xs text-subtle">Not rated</span>
  return (
    <span className={cn("inline-flex items-center gap-1.5 text-xs font-medium capitalize", CRIT_TEXT[value])}>
      <span className={cn("size-1.5 rounded-full", CRIT_DOT[value])} aria-hidden />
      {value}
    </span>
  )
}

interface AssetHit { id: string; hostname: string; criticality: Criticality | null; environment: string | null; owner: string | null; business_unit: string | null }

/** Asset name plus its inventory context (criticality, owner), linked to the asset page. */
export function AssetContext({ name }: { name: string }) {
  const { can } = useAuth()
  const q = useQuery({
    queryKey: ["assets", "lookup", name],
    queryFn: () => api<Record<string, AssetHit>>(`/assets/lookup/by-name?name=${encodeURIComponent(name)}`),
    enabled: can("assets.read"),
    staleTime: 60_000,
  })
  const hit = q.data?.[name]
  if (!hit) return <span className="font-mono">{name}</span>
  const who = [hit.environment, hit.owner, hit.business_unit].filter(Boolean).join(" · ")
  return (
    <span className="inline-flex flex-col gap-0.5" data-testid="asset-context">
      <Link href={`/assets/${hit.id}`} className="font-mono hover:underline">{name}</Link>
      <span className="inline-flex items-center gap-2"><CriticalityLabel value={hit.criticality} />{who && <span className="text-[11px] text-muted-foreground">{who}</span>}</span>
    </span>
  )
}

const FIELD = "flex flex-col gap-1 text-xs font-medium text-muted-foreground"
const SELECT = "h-9 rounded-md border bg-background px-2 text-sm text-foreground"

/** Create (no asset) or edit an asset's business context. */
export function AssetDialog({ asset, onClose, onSaved }: { asset?: Asset; onClose: () => void; onSaved?: (a: Asset) => void }) {
  const qc = useQueryClient()
  const [f, setF] = useState({
    hostname: asset?.hostname ?? "",
    ips: (asset?.ips ?? []).join(", "),
    os: asset?.os ?? "",
    criticality: asset?.criticality ?? "",
    environment: asset?.environment ?? "",
    owner: asset?.owner ?? "",
    business_unit: asset?.business_unit ?? "",
    location: asset?.location ?? "",
    tags: (asset?.tags ?? []).join(", "),
    notes: asset?.notes ?? "",
  })
  const set = (k: keyof typeof f) => (e: { target: { value: string } }) => setF({ ...f, [k]: e.target.value })
  const save = useMutation({
    mutationFn: () => {
      const text = ["os", "owner", "business_unit", "location", "notes"] as const
      const body: Record<string, unknown> = {
        ips: f.ips.split(/[\s,;]+/).filter(Boolean),
        tags: f.tags.split(/[,;]+/).map((t) => t.trim()).filter(Boolean),
      }
      const clear: string[] = []
      for (const k of text) {
        if (f[k].trim()) body[k] = f[k].trim()
        else if (asset?.[k]) clear.push(k)
      }
      if (f.criticality) body.criticality = f.criticality
      else if (asset?.criticality) clear.push("criticality")
      if (f.environment) body.environment = f.environment
      else if (asset?.environment) clear.push("environment")
      if (asset) return api<Asset>(`/assets/${asset.id}`, { method: "PATCH", body: { ...body, clear } })
      return api<Asset>("/assets", { method: "POST", body: { ...body, hostname: f.hostname.trim() } })
    },
    onSuccess: (a) => {
      void qc.invalidateQueries({ queryKey: ["assets"] })
      toast.success(asset ? "Asset updated" : "Asset added")
      onSaved?.(a)
      onClose()
    },
  })
  return (
    <Dialog open onOpenChange={(o) => !o && !save.isPending && onClose()}>
      <DialogContent className="sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>{asset ? `Edit ${asset.hostname}` : "Add asset"}</DialogTitle>
          <DialogDescription>
            Business context is set here and is never overwritten by discovery. Criticality adds to the risk score of alerts and cases on this asset, and a critical asset raises a new incident&apos;s default priority by one level.
          </DialogDescription>
        </DialogHeader>
        <form className="grid gap-3 sm:grid-cols-2" onSubmit={(e) => { e.preventDefault(); save.mutate() }}>
          {!asset && (
            <label className={cn(FIELD, "sm:col-span-2")}>Host name
              <Input required autoFocus value={f.hostname} onChange={set("hostname")} placeholder="dc01.corp.local" />
            </label>
          )}
          <label className={FIELD}>Criticality
            <select className={SELECT} value={f.criticality} onChange={set("criticality")}>
              <option value="">Not rated</option>
              {CRITICALITIES.map((c) => <option key={c} value={c} className="capitalize">{c}</option>)}
            </select>
          </label>
          <label className={FIELD}>Environment
            <select className={SELECT} value={f.environment} onChange={set("environment")}>
              <option value="">Not set</option>
              {ENVIRONMENTS.map((c) => <option key={c} value={c}>{c}</option>)}
            </select>
          </label>
          <label className={FIELD}>Owner<Input value={f.owner} onChange={set("owner")} placeholder="Team or person accountable" /></label>
          <label className={FIELD}>Business unit<Input value={f.business_unit} onChange={set("business_unit")} /></label>
          <label className={FIELD}>IP addresses<Input value={f.ips} onChange={set("ips")} placeholder="10.0.0.10, 10.0.1.10" /></label>
          <label className={FIELD}>Operating system<Input value={f.os} onChange={set("os")} /></label>
          <label className={FIELD}>Location<Input value={f.location} onChange={set("location")} /></label>
          <label className={FIELD}>Tags<Input value={f.tags} onChange={set("tags")} placeholder="tier0, pci" /></label>
          <label className={cn(FIELD, "sm:col-span-2")}>Notes<Textarea rows={3} value={f.notes} onChange={set("notes")} /></label>
          {save.isError && <div className="sm:col-span-2"><FormError lines={errorLines(save.error)} /></div>}
          <DialogFooter className="sm:col-span-2">
            <Button type="button" variant="outline" onClick={onClose} disabled={save.isPending}>Cancel</Button>
            <Button type="submit" disabled={save.isPending || (!asset && !f.hostname.trim())}>
              {save.isPending && <Loader2 className="size-4 animate-spin" />} {asset ? "Save" : "Add asset"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

interface ImportResult { valid: number; errors: string[]; created: number; updated: number }

export function ImportDialog({ onClose }: { onClose: () => void }) {
  const qc = useQueryClient()
  const [file, setFile] = useState<File | null>(null)
  const [check, setCheck] = useState<ImportResult | null>(null)
  const send = useMutation({
    mutationFn: (dry: boolean) => {
      const fd = new FormData()
      fd.append("file", file as File)
      return api<ImportResult>(`/assets/import${dry ? "?dry_run=true" : ""}`, { method: "POST", body: fd })
    },
    onSuccess: (r, dry) => {
      if (dry) { setCheck(r); return }
      void qc.invalidateQueries({ queryKey: ["assets"] })
      toast.success(`Imported: ${r.created} added, ${r.updated} updated`)
      onClose()
    },
  })
  return (
    <Dialog open onOpenChange={(o) => !o && !send.isPending && onClose()}>
      <DialogContent className="sm:max-w-xl">
        <DialogHeader>
          <DialogTitle>Import assets from CSV</DialogTitle>
          <DialogDescription>
            UTF-8 CSV with a header line. Only <span className="font-mono">hostname</span> is required; other columns: ips, os, criticality, environment, owner, business_unit, location, tags, notes. Separate several IPs or tags with “;”. Existing assets are updated with the columns present; the file is checked before anything is saved.
          </DialogDescription>
        </DialogHeader>
        <pre className="overflow-x-auto rounded-md bg-muted/60 px-3 py-2 font-mono text-[11px] text-muted-foreground">
{`hostname,ips,criticality,environment,owner,tags
dc01.corp.local,10.0.0.10,critical,production,IT Ops,tier0;ad`}
        </pre>
        <Input type="file" accept=".csv,text/csv" aria-label="CSV file" onChange={(e) => { setFile(e.target.files?.[0] ?? null); setCheck(null) }} />
        {check && (
          <div className="rounded-md border px-3 py-2 text-sm" data-testid="import-check">
            <p><span className="font-medium">{check.valid}</span> valid row(s){check.errors.length ? `, ${check.errors.length} problem(s):` : "."}</p>
            {check.errors.length > 0 && (
              <ul className="mt-1 max-h-40 list-disc overflow-y-auto pl-5 text-xs text-muted-foreground">
                {check.errors.map((e) => <li key={e}>{e}</li>)}
              </ul>
            )}
          </div>
        )}
        {send.isError && <FormError lines={errorLines(send.error)} />}
        <DialogFooter>
          <Button variant="outline" onClick={onClose} disabled={send.isPending}>Cancel</Button>
          {!check ? (
            <Button disabled={!file || send.isPending} onClick={() => send.mutate(true)}>
              {send.isPending && <Loader2 className="size-4 animate-spin" />} Check file
            </Button>
          ) : (
            <Button disabled={!check.valid || send.isPending} onClick={() => send.mutate(false)}>
              {send.isPending && <Loader2 className="size-4 animate-spin" />} Import {check.valid} row(s)
            </Button>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
