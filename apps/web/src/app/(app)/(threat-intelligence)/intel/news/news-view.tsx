"use client"

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { useState } from "react"
import { ExternalLink, Loader2, Newspaper, RefreshCw, Search, Settings2 } from "lucide-react"
import { toast } from "sonner"

import { PageHeader } from "@/components/layout/page-header"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { ErrorState, LoadingState } from "@/components/ui/states"
import { Switch } from "@/components/ui/switch"
import { api, errorLines } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import { formatRelative } from "@/lib/format"
import { cn } from "@/lib/utils"
import { safeHref } from "@/lib/safe-href"

interface Item { id: string; source: string; source_name: string; title: string; url: string; summary: string | null; cves: string[]; affects: Record<string, number>; published_at: string }
interface Feed { enabled: boolean; last_fetch: string | null; last_result: Record<string, { items?: number; new?: number; error?: string }> | null; items: Item[] }
interface Settings { enabled: boolean; sources: string[]; interval_minutes: number; available: { key: string; name: string; url: string }[] }

export function NewsView() {
  const { can } = useAuth()
  const manage = can("settings.manage")
  const qc = useQueryClient()
  const [q, setQ] = useState("")
  const [days, setDays] = useState(7)
  const [relevant, setRelevant] = useState(false)
  const [config, setConfig] = useState(false)
  const feed = useQuery({
    queryKey: ["news", days, q, relevant],
    queryFn: () => api<Feed>("/news", { query: { days, q: q.trim() || undefined, relevant: relevant || undefined } }),
  })
  const refresh = useMutation({
    mutationFn: () => api<Record<string, { new?: number; error?: string }>>("/news/refresh", { method: "POST" }),
    onSuccess: (r) => {
      const added = Object.values(r).reduce((n, x) => n + (x.new ?? 0), 0)
      const failed = Object.entries(r).filter(([, x]) => x.error).map(([k]) => k)
      toast.success(`${added} new items` + (failed.length ? `; failed: ${failed.join(", ")}` : ""))
      void qc.invalidateQueries({ queryKey: ["news"] })
    },
    onError: (e) => toast.error(errorLines(e).join("; ")),
  })
  const errors = Object.entries(feed.data?.last_result ?? {}).filter(([, r]) => r.error)
  return (
    <>
      <PageHeader title="Cyber News"
        description="Recent advisories and security news from curated public sources. Items that name a CVE with an active finding on your assets are flagged, so you see first what affects you."
        actions={manage && <div className="flex gap-2">
          <Button size="sm" variant="outline" onClick={() => setConfig(true)}><Settings2 className="size-3.5" /> Sources</Button>
          <Button size="sm" variant="outline" disabled={!feed.data?.enabled || refresh.isPending} onClick={() => refresh.mutate()}>{refresh.isPending ? <Loader2 className="size-3.5 animate-spin" /> : <RefreshCw className="size-3.5" />} Fetch now</Button>
        </div>} />
      {feed.data && !feed.data.enabled && (
        <div className="mb-4 rounded-lg border border-dashed px-4 py-3 text-xs text-muted-foreground">
          Cyber news is off. It needs outbound HTTPS from the VEXORA worker to the selected news sites{manage ? "; turn it on under Sources." : "; ask an administrator to turn it on."}
        </div>
      )}
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <div className="relative min-w-60 flex-1"><Search className="absolute top-2.5 left-2.5 size-3.5 text-subtle" />
          <Input aria-label="Search news" className="h-9 pl-8" placeholder="Search titles and summaries (e.g. Fortinet, ransomware, CVE-2026-)" value={q} onChange={(e) => setQ(e.target.value)} /></div>
        <select aria-label="Period" className="h-9 rounded-md border bg-background px-2 text-sm" value={days} onChange={(e) => setDays(Number(e.target.value))}>
          {[1, 7, 14, 30].map((d) => <option key={d} value={d}>Last {d === 1 ? "24 hours" : `${d} days`}</option>)}
        </select>
        <label className="flex items-center gap-2 text-xs"><Switch checked={relevant} onCheckedChange={setRelevant} /> Only what affects my assets</label>
      </div>
      {errors.length > 0 && <p className="mb-2 text-[11px] text-sev-high">Last fetch failed for: {errors.map(([k, r]) => `${k} (${r.error})`).join(", ")}</p>}
      {feed.isPending ? <LoadingState /> : feed.isError ? <ErrorState error={feed.error} onRetry={() => void feed.refetch()} /> : feed.data.items.length === 0 ? (
        <div className="rounded-lg border border-dashed px-4 py-10 text-center"><Newspaper className="mx-auto size-6 text-subtle" />
          <p className="mt-2 text-sm font-medium">{relevant ? "Nothing in this period names a CVE found on your assets" : "No news in this period"}</p></div>
      ) : (
        <ol className="flex flex-col divide-y rounded-lg border bg-card" data-testid="news-items">
          {feed.data.items.map((i) => {
            const hit = Object.keys(i.affects).length > 0
            return (
              <li key={i.id} className={cn("px-4 py-3", hit && "border-l-2 border-l-sev-critical")}>
                <div className="flex items-start justify-between gap-3">
                  <a href={safeHref(i.url)} target="_blank" rel="noopener noreferrer nofollow" className="text-sm font-medium hover:underline">{i.title} <ExternalLink className="inline size-3 text-subtle" /></a>
                  <span className="shrink-0 text-[11px] text-subtle">{formatRelative(i.published_at)}</span>
                </div>
                <p className="mt-0.5 text-[11px] text-subtle">{i.source_name}</p>
                {i.summary && <p className="mt-1 line-clamp-2 text-xs text-muted-foreground">{i.summary}</p>}
                {i.cves.length > 0 && <p className="mt-1.5 flex flex-wrap gap-1">{i.cves.map((c) => (
                  <span key={c} className={cn("rounded px-1.5 py-0.5 font-mono text-[10px]", i.affects[c] ? "bg-sev-critical/15 text-sev-critical" : "bg-muted text-muted-foreground")}>
                    {c}{i.affects[c] ? ` · ${i.affects[c]} asset${i.affects[c] > 1 ? "s" : ""}` : ""}</span>))}</p>}
              </li>
            )
          })}
        </ol>
      )}
      {feed.data?.last_fetch && <p className="mt-2 text-[11px] text-subtle">Last fetched {formatRelative(feed.data.last_fetch)}</p>}
      {config && <SourcesDialog onClose={() => setConfig(false)} />}
    </>
  )
}

function SourcesDialog({ onClose }: { onClose: () => void }) {
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ["news", "settings"], queryFn: () => api<Settings>("/news/settings") })
  const [draft, setDraft] = useState<Settings | null>(null)
  const v = draft ?? q.data
  const save = useMutation({
    mutationFn: () => api("/news/settings", { method: "PUT", body: { enabled: v?.enabled, sources: v?.sources, interval_minutes: v?.interval_minutes } }),
    onSuccess: () => { toast.success("News sources saved"); void qc.invalidateQueries({ queryKey: ["news"] }); onClose() },
    onError: (e) => toast.error(errorLines(e).join("; ")),
  })
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader><DialogTitle>News sources</DialogTitle>
          <DialogDescription>Only these curated feeds can be fetched. The worker makes outbound HTTPS requests to the sites you select.</DialogDescription></DialogHeader>
        {!v ? <LoadingState /> : (
          <div className="grid gap-3 text-xs">
            <label className="flex items-center gap-2 font-medium"><Switch checked={v.enabled} onCheckedChange={(on) => setDraft({ ...v, enabled: on })} /> Fetch cyber news</label>
            <fieldset className="grid gap-1.5" disabled={!v.enabled}>
              {v.available.map((s) => (
                <label key={s.key} className="flex items-center gap-2">
                  <input type="checkbox" checked={v.sources.includes(s.key)} onChange={(e) => setDraft({ ...v, sources: e.target.checked ? [...v.sources, s.key] : v.sources.filter((x) => x !== s.key) })} />
                  {s.name} <span className="truncate font-mono text-[10px] text-subtle">{new URL(s.url).host}</span>
                </label>
              ))}
            </fieldset>
            <label className="flex items-center gap-2">Every
              <select className="h-7 rounded-md border bg-background px-1.5" value={v.interval_minutes} disabled={!v.enabled} onChange={(e) => setDraft({ ...v, interval_minutes: Number(e.target.value) })}>
                {[30, 60, 180, 360, 1440].map((m) => <option key={m} value={m}>{m < 60 ? `${m} minutes` : m === 1440 ? "day" : `${m / 60} hour${m > 60 ? "s" : ""}`}</option>)}
              </select></label>
          </div>
        )}
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>Cancel</Button>
          <Button disabled={!draft || save.isPending} onClick={() => save.mutate()}>{save.isPending && <Loader2 className="size-4 animate-spin" />} Save</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
