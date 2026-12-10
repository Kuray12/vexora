"use client"

import { useQuery } from "@tanstack/react-query"
import { usePathname, useRouter, useSearchParams } from "next/navigation"
import { Search, X } from "lucide-react"
import { useState } from "react"

import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { api } from "@/lib/api"
import { useDebounced } from "@/lib/hooks"
import type { EntityHit, Seed } from "@/lib/correlation"
import { formatRelative } from "@/lib/format"
import { cn } from "@/lib/utils"

export const WINDOWS = [{ h: 6, label: "±6 h" }, { h: 24, label: "±24 h" }, { h: 72, label: "±3 days" }, { h: 168, label: "±7 days" }]

/** Seed and window live in the URL so views are linkable from alerts and investigations. */
export function useSeed(): { seed: Seed; hours: number; set: (s: Seed | null, hours?: number) => void } {
  const params = useSearchParams()
  const router = useRouter()
  const path = usePathname()
  const seed: Seed = {
    investigation: params.get("investigation") ?? undefined,
    alert: params.get("alert") ?? undefined,
    entity: params.get("entity") ?? undefined,
  }
  const hours = Number(params.get("hours") ?? 24) || 24
  function set(s: Seed | null, h = hours) {
    const q = new URLSearchParams()
    if (s?.investigation) q.set("investigation", s.investigation)
    else if (s?.alert) q.set("alert", s.alert)
    else if (s?.entity) q.set("entity", s.entity)
    q.set("hours", String(h))
    router.replace(`${path}?${q.toString()}`)
  }
  return { seed, hours, set }
}

export function SeedBar({ label, seed, hours, onChange }: {
  label: string | null; seed: Seed; hours: number; onChange: (s: Seed | null, hours?: number) => void
}) {
  const [q, setQ] = useState("")
  const [open, setOpen] = useState(false)
  const search = useDebounced(q)
  const hits = useQuery({
    queryKey: ["correlation", "entities", search],
    queryFn: () => api<EntityHit[]>("/correlation/entities", { query: { q: search, limit: 12 } }),
    enabled: open,
  })
  const active = Boolean(seed.investigation || seed.alert || seed.entity)
  return (
    <div className="mb-4 flex flex-col gap-2 rounded-lg border bg-card p-2 lg:flex-row lg:items-center">
      <div className="relative lg:w-80">
        <Search className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-subtle" aria-hidden />
        <Input aria-label="Search entity" placeholder="Search host, user, IP, domain…" className="h-8 pl-8 text-xs" value={q}
          onFocus={() => setOpen(true)} onBlur={() => setTimeout(() => setOpen(false), 150)} onChange={(e) => { setQ(e.target.value); setOpen(true) }} />
        {open && (
          <ul className="absolute top-9 z-20 max-h-72 w-full overflow-y-auto rounded-md border bg-popover py-1 shadow-md" role="listbox" aria-label="Entities">
            {hits.isPending ? <li className="px-3 py-2 text-xs text-subtle">Searching…</li> :
              hits.data?.length === 0 ? <li className="px-3 py-2 text-xs text-subtle">No entity matches. Entities come from ingested alerts.</li> :
                hits.data?.map((h) => (
                  <li key={h.id}>
                    <button type="button" role="option" aria-selected={seed.entity === h.id} className="flex w-full items-center gap-2 px-3 py-1.5 text-left text-xs hover:bg-muted"
                      onMouseDown={(e) => e.preventDefault()} onClick={() => { onChange({ entity: h.id }); setQ(""); setOpen(false) }}>
                      <Badge variant="outline" className="font-mono">{h.type}</Badge>
                      <span className="line-clamp-1 flex-1 font-mono">{h.value}</span>
                      <span className="text-subtle">{h.alert_count} alerts · {formatRelative(h.last_seen)}</span>
                    </button>
                  </li>
                ))}
          </ul>
        )}
      </div>
      {active && label && (
        <span className="flex min-w-0 items-center gap-1 text-xs">
          <span className="text-subtle">Centered on</span>
          <Badge variant="secondary" className="max-w-96 justify-start" title={label ?? undefined}><span className="min-w-0 truncate">{label}</span></Badge>
          <Button variant="ghost" size="icon-xs" aria-label="Clear" onClick={() => onChange(null)}><X className="size-3" /></Button>
        </span>
      )}
      <div className="flex gap-1 lg:ml-auto" role="group" aria-label="Time window">
        {WINDOWS.map((w) => (
          <button key={w.h} type="button" aria-pressed={hours === w.h} onClick={() => onChange(active ? seed : null, w.h)}
            className={cn("rounded-md px-2 py-1 text-xs", hours === w.h ? "bg-primary text-primary-foreground" : "text-muted-foreground hover:bg-muted")}>{w.label}</button>
        ))}
      </div>
    </div>
  )
}
