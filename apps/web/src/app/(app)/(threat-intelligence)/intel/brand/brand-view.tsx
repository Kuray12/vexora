"use client"

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { useSearchParams } from "next/navigation"
import { Fragment, useEffect, useState } from "react"
import { ChevronDown, ChevronRight, Copy, Loader2, Mail, Pause, Pencil, Play, Plus, Radar, RefreshCw, Search, Trash2 } from "lucide-react"
import { toast } from "sonner"

import { PageHeader } from "@/components/layout/page-header"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { StatTile } from "@/components/ui/stat-tile"
import { ErrorState, LoadingState } from "@/components/ui/states"
import { Textarea } from "@/components/ui/textarea"
import { api, errorLines } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import { type BrandLookalike, type BrandMonitor, httpTone, LEVEL_CLASS, STATE_CLASS, registeredAgo } from "@/lib/brand"
import { formatDateTime, formatRelative } from "@/lib/format"
import { cn } from "@/lib/utils"

interface Feed {
  items: BrandLookalike[]
  stats: { registered: number; new_24h: number; live: number; with_mx: number; registered_30d: number; high_risk: number; last_checked_at: string | null }
  states: Record<string, string>
  checked_at: string
}

const REFRESH_MS = 15_000
const SELECT = "h-9 rounded-md border bg-background px-2 text-sm"

/** Re-render every few seconds so "x seconds ago" stays true between refetches. */
function useNow(every = 5000): number {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), every)
    return () => clearInterval(t)
  }, [every])
  return now
}

export function BrandView() {
  const { can } = useAuth()
  const manage = can("brand_monitoring.manage")
  const params = useSearchParams()
  const now = useNow()
  const [monitorId, setMonitorId] = useState<string>("")
  const [q, setQ] = useState(params.get("domain") ?? "")
  const [level, setLevel] = useState("")
  const [state, setState] = useState("")
  const [open, setOpen] = useState<string | null>(params.get("domain"))
  const [editing, setEditing] = useState<BrandMonitor | "new" | null>(null)

  const monitors = useQuery({ queryKey: ["brand", "monitors"], queryFn: () => api<BrandMonitor[]>("/brand/monitors"), refetchInterval: REFRESH_MS })
  const feed = useQuery({
    queryKey: ["brand", "lookalikes", monitorId, q, level, state],
    queryFn: () => api<Feed>("/brand/lookalikes", {
      query: { monitor_id: monitorId || undefined, q: q.trim() || undefined, level: level || undefined, state: state || undefined },
    }),
    refetchInterval: REFRESH_MS,
  })
  const s = feed.data?.stats
  const lastUpdate = feed.dataUpdatedAt ? Math.max(0, Math.round((now - feed.dataUpdatedAt) / 1000)) : null

  return (
    <>
      <PageHeader title="Brand Monitoring"
        description="Lookalike domains of your brand (typos, look-alike characters, other TLDs, brand plus a lure word) and new certificates that name it. Every domain is checked continuously: DNS, web status code, registration date and registrar."
        actions={manage && <Button size="sm" onClick={() => setEditing("new")}><Plus className="size-3.5" /> Add brand</Button>} />

      <div className="mb-4 flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] text-muted-foreground" data-testid="brand-live">
        <span className="flex items-center gap-1.5 font-medium text-sev-low">
          <span className="relative flex size-2"><span className="absolute inline-flex size-full animate-ping rounded-full bg-sev-low opacity-60 motion-reduce:hidden" /><span className="relative inline-flex size-2 rounded-full bg-sev-low" /></span>
          Live
        </span>
        <span>Page refreshes every 15 s{lastUpdate !== null && ` · updated ${lastUpdate}s ago`}</span>
        <span>Last domain check {formatRelative(s?.last_checked_at, now)}</span>
        <span>Risky domains are re-checked every 10 min, others every 30 min; discovery every 12 h, CT logs hourly</span>
      </div>

      {monitors.isPending ? <LoadingState /> : monitors.isError ? <ErrorState error={monitors.error} onRetry={() => void monitors.refetch()} /> : monitors.data.length === 0 ? (
        <div className="rounded-lg border border-dashed px-4 py-10 text-center">
          <Radar className="mx-auto size-6 text-subtle" />
          <p className="mt-2 text-sm font-medium">No brand monitored yet</p>
          <p className="mx-auto mt-1 max-w-lg text-xs text-muted-foreground">Add your brand and its official domains. VEXORA generates the lookalikes attackers register, keeps those that exist and checks them around the clock. It needs outbound DNS, HTTPS (RDAP, crt.sh, the lookalike sites) and WHOIS (port 43) from the worker.</p>
          {manage && <Button size="sm" className="mt-3" onClick={() => setEditing("new")}><Plus className="size-3.5" /> Add brand</Button>}
        </div>
      ) : (
        <>
          <div className="mb-4 grid gap-3 md:grid-cols-2 xl:grid-cols-3" data-testid="brand-monitors">
            {monitors.data.map((m) => <MonitorCard key={m.id} m={m} now={now} manage={manage} active={monitorId === m.id}
              onSelect={() => setMonitorId(monitorId === m.id ? "" : m.id)} onEdit={() => setEditing(m)} />)}
          </div>
          <div className="mb-4 grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
            <StatTile label="Registered lookalikes" value={s?.registered ?? null} />
            <StatTile label="New in 24 h" value={s?.new_24h ?? null} tone={s?.new_24h ? "warning" : "default"} />
            <StatTile label="High / critical risk" value={s?.high_risk ?? null} tone={s?.high_risk ? "critical" : "default"} />
            <StatTile label="Live websites" value={s?.live ?? null} tone={s?.live ? "high" : "default"} />
            <StatTile label="Can receive e-mail" value={s?.with_mx ?? null} hint="MX record: usable for phishing mail" />
            <StatTile label="Registered < 30 days" value={s?.registered_30d ?? null} tone={s?.registered_30d ? "high" : "default"} />
          </div>
          <div className="mb-3 flex flex-wrap items-center gap-2">
            <div className="relative min-w-60 flex-1"><Search className="absolute top-2.5 left-2.5 size-3.5 text-subtle" />
              <Input aria-label="Search domains" className="h-9 pl-8" placeholder="Search domain or page title" value={q} onChange={(e) => setQ(e.target.value)} /></div>
            <select aria-label="Risk" className={SELECT} value={level} onChange={(e) => setLevel(e.target.value)}>
              <option value="">All risk levels</option>{["critical", "high", "medium", "low"].map((l) => <option key={l} value={l}>{l}</option>)}
            </select>
            <select aria-label="Status" className={SELECT} value={state} onChange={(e) => setState(e.target.value)}>
              <option value="">All statuses</option>{Object.entries(feed.data?.states ?? {}).filter(([k]) => k !== "unregistered").map(([k, v]) => <option key={k} value={k}>{v}</option>)}
            </select>
          </div>
          {feed.isPending ? <LoadingState /> : feed.isError ? <ErrorState error={feed.error} onRetry={() => void feed.refetch()} /> : feed.data.items.length === 0 ? (
            <div className="rounded-lg border border-dashed px-4 py-10 text-center text-sm text-muted-foreground">
              {monitors.data.some((m) => m.scan_pending) ? <><Loader2 className="mx-auto mb-2 size-5 animate-spin" />Discovery is running. Lookalikes appear here as they are found.</> : "No registered lookalike matches these filters."}
            </div>
          ) : (
            <div className="overflow-x-auto rounded-lg border bg-card">
              <table className="w-full min-w-[1080px] table-fixed text-xs" data-testid="brand-lookalikes">
                <colgroup>
                  <col className="w-7" /><col className="w-24" /><col className="w-[22%]" /><col className="w-[26%]" /><col className="w-16" />
                  <col className="w-36" /><col className="w-32" /><col className="w-32" /><col className="w-10" />
                </colgroup>
                <thead className="border-b text-left text-[11px] text-muted-foreground">
                  <tr>
                    <th className="w-6" /><th className="px-2 py-2 font-medium">Risk</th><th className="px-2 font-medium">Lookalike domain</th>
                    <th className="px-2 font-medium">Status</th><th className="px-2 font-medium">DNS</th><th className="px-2 font-medium">Registered</th>
                    <th className="px-2 font-medium">First seen</th><th className="px-2 font-medium">Last check</th><th className="w-10" />
                  </tr>
                </thead>
                <tbody className="divide-y">
                  {feed.data.items.map((r) => (
                    <Row key={r.id} r={r} now={now} manage={manage}
                      open={open === r.id || open === r.domain} onToggle={() => setOpen(open === r.id || open === r.domain ? null : r.id)} />
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
      {editing && <MonitorDialog monitor={editing === "new" ? null : editing} onClose={() => setEditing(null)} />}
    </>
  )
}

function MonitorCard({ m, now, manage, active, onSelect, onEdit }: { m: BrandMonitor; now: number; manage: boolean; active: boolean; onSelect: () => void; onEdit: () => void }) {
  const qc = useQueryClient()
  const done = () => void qc.invalidateQueries({ queryKey: ["brand"] })
  const scan = useMutation({ mutationFn: () => api(`/brand/monitors/${m.id}/scan`, { method: "POST" }), onSuccess: () => { toast.success("Scan queued; results appear within a few minutes"); done() }, onError: (e) => toast.error(errorLines(e).join("; ")) })
  const toggle = useMutation({ mutationFn: () => api(`/brand/monitors/${m.id}`, { method: "PATCH", body: { enabled: !m.enabled } }), onSuccess: done, onError: (e) => toast.error(errorLines(e).join("; ")) })
  const remove = useMutation({ mutationFn: () => api(`/brand/monitors/${m.id}`, { method: "DELETE" }), onSuccess: () => { toast.success("Brand removed"); done() }, onError: (e) => toast.error(errorLines(e).join("; ")) })
  const ctErrors = m.last_ct?.errors ?? []
  return (
    <div className={cn("rounded-lg border bg-card p-3 transition-colors", active && "border-primary ring-1 ring-primary/40", !m.enabled && "opacity-60")}>
      <div className="flex items-start justify-between gap-2">
        <button type="button" className="min-w-0 text-left" onClick={onSelect} title={active ? "Show all brands" : "Show only this brand"}>
          <p className="truncate text-sm font-semibold">{m.name}</p>
          <p className="truncate font-mono text-[11px] text-muted-foreground">{m.domains.join(", ")}</p>
        </button>
        {manage && <div className="flex shrink-0 gap-0.5">
          <Button size="icon-xs" variant="ghost" title="Scan now" disabled={scan.isPending || !m.enabled} onClick={() => scan.mutate()}><RefreshCw className={cn("size-3.5", (scan.isPending || m.scan_pending) && "animate-spin")} /></Button>
          <Button size="icon-xs" variant="ghost" title={m.enabled ? "Pause" : "Resume"} onClick={() => toggle.mutate()}>{m.enabled ? <Pause className="size-3.5" /> : <Play className="size-3.5" />}</Button>
          <Button size="icon-xs" variant="ghost" title="Edit" onClick={onEdit}><Pencil className="size-3.5" /></Button>
          <Button size="icon-xs" variant="ghost" title="Delete" onClick={() => { if (confirm(`Stop monitoring ${m.name} and delete its lookalikes?`)) remove.mutate() }}><Trash2 className="size-3.5" /></Button>
        </div>}
      </div>
      <div className="mt-2 flex flex-wrap gap-x-3 gap-y-0.5 text-[11px]">
        <span><b>{m.counts.registered ?? 0}</b> registered</span>
        <span className={cn(m.counts.high_risk ? "text-sev-critical" : "text-muted-foreground")}><b>{m.counts.high_risk ?? 0}</b> high risk</span>
        <span className={cn(m.counts.live ? "text-sev-high" : "text-muted-foreground")}><b>{m.counts.live ?? 0}</b> live</span>
      </div>
      <p className="mt-1 text-[10px] text-subtle">
        {!m.enabled ? "Paused" : m.scan_pending ? "Discovery queued / running…" : <>Discovery {formatRelative(m.last_scan_at, now)}{m.last_scan?.candidates ? ` · ${m.last_scan.candidates} candidates checked` : ""}{m.last_scan?.error ? ` · failed: ${m.last_scan.error}` : ""}</>}
        {m.last_ct_at && <> · CT {formatRelative(m.last_ct_at, now)}</>}
      </p>
      {ctErrors.length > 0 && <p className="mt-0.5 text-[10px] text-sev-medium" title={ctErrors.join("\n")}>CT search incomplete: {ctErrors[0]}</p>}
    </div>
  )
}

function Row({ r, now, manage, open, onToggle }: { r: BrandLookalike; now: number; manage: boolean; open: boolean; onToggle: () => void }) {
  const qc = useQueryClient()
  const check = useMutation({
    mutationFn: () => api<BrandLookalike>(`/brand/lookalikes/${r.id}/check`, { method: "POST" }),
    onSuccess: (x) => { toast.success(`${x.defanged}: ${x.web_state_label}${x.http_status ? ` (HTTP ${x.http_status})` : ""}`); void qc.invalidateQueries({ queryKey: ["brand"] }) },
    onError: (e) => toast.error(errorLines(e).join("; ")),
  })
  const tone = httpTone(r.http_status)
  return (
    <Fragment>
      <tr className={cn("cursor-pointer align-top hover:bg-muted/40", open && "bg-muted/30")} onClick={onToggle} data-testid={`brand-row-${r.domain}`}>
        <td className="py-2.5 pl-2 text-subtle">{open ? <ChevronDown className="size-3.5" /> : <ChevronRight className="size-3.5" />}</td>
        <td className="px-2 py-2.5"><span className={cn("inline-flex min-w-16 items-center justify-center gap-1 rounded-md border px-1.5 py-0.5 text-[11px] font-semibold", LEVEL_CLASS[r.risk_level])}>{r.risk} · {r.risk_level}</span></td>
        <td className="px-2 py-2.5">
          <div className="flex items-center gap-1.5">
            <span className="truncate font-mono text-[12px] font-medium" title={r.domain}>{r.defanged}</span>
            <button type="button" title="Copy domain" className="text-subtle hover:text-foreground" onClick={(e) => { e.stopPropagation(); void navigator.clipboard.writeText(r.domain); toast.success("Copied") }}><Copy className="size-3" /></button>
          </div>
          <p className="mt-0.5 truncate text-[10px] text-subtle">{r.technique.replace(/-/g, " ")} of <span className="font-mono">{r.imitates}</span>{r.display && <> · punycode <span className="font-mono">{r.domain}</span></>}</p>
        </td>
        <td className="px-2 py-2.5">
          <div className="flex flex-wrap items-center gap-1">
            {r.http_status !== null && <span className={cn("rounded px-1.5 py-0.5 font-mono text-[11px] font-semibold", tone)}>HTTP {r.http_status}</span>}
            <span className={cn("rounded border px-1.5 py-0.5 text-[11px]", STATE_CLASS[r.web_state] ?? "text-muted-foreground")}>{r.web_state_label}</span>
          </div>
          {r.title && <p className="mt-0.5 truncate text-[10px] text-muted-foreground" title={r.title}>“{r.title}”</p>}
          {!r.title && r.http_error && <p className="mt-0.5 truncate text-[10px] text-subtle">{r.http_error}</p>}
        </td>
        <td className="px-2 py-2.5 text-[11px]">
          <p>{r.a_records.length ? `${r.a_records.length} IP` : <span className="text-subtle">no A</span>}</p>
          {r.mx_records.length > 0 && <p className="flex items-center gap-1 text-sev-high"><Mail className="size-3" /> MX</p>}
        </td>
        <td className="px-2 py-2.5 text-[11px]">
          {r.registered_at ? <><p title={formatDateTime(r.registered_at)}>{r.registered_at.slice(0, 10)}</p><p className={cn("text-[10px]", registeredAgo(r.registered_at, now).recent ? "font-medium text-sev-high" : "text-subtle")}>{registeredAgo(r.registered_at, now).label}</p></>
            : <span className="text-subtle" title={r.registration_error ?? undefined}>{r.registration_checked_at ? "unknown" : "checking…"}</span>}
          {r.registrar && <p className="max-w-36 truncate text-[10px] text-subtle" title={r.registrar}>{r.registrar}</p>}
        </td>
        <td className="px-2 py-2.5 text-[11px] whitespace-nowrap" title={formatDateTime(r.first_seen_at)}>{formatRelative(r.first_seen_at, now)}<p className="text-[10px] text-subtle">{r.source === "ct" ? "CT log" : r.source}</p></td>
        <td className="px-2 py-2.5 text-[11px] whitespace-nowrap" title={formatDateTime(r.last_checked_at)}>{r.last_checked_at ? formatRelative(r.last_checked_at, now) : "pending"}<p className="text-[10px] text-subtle">next {formatRelative(r.next_check_at, now)}</p></td>
        <td className="px-2 py-2.5" onClick={(e) => e.stopPropagation()}>
          {manage && <Button size="icon-xs" variant="ghost" title="Check now" disabled={check.isPending} onClick={() => check.mutate()}>
            {check.isPending ? <Loader2 className="size-3.5 animate-spin" /> : <RefreshCw className="size-3.5" />}</Button>}
        </td>
      </tr>
      {open && (
        <tr className="bg-muted/20">
          <td />
          <td colSpan={8} className="pt-1 pr-4 pb-4 pl-2">
            <div className="grid gap-4 text-[11px] lg:grid-cols-3 [&>div]:min-w-0">
              <div>
                <p className="mb-1 font-semibold">Why this risk</p>
                <ul className="list-disc space-y-0.5 pl-4">{r.reasons.map((x) => <li key={x}>{x}</li>)}</ul>
                <p className="mt-3 mb-1 font-semibold">Web</p>
                <dl className="grid grid-cols-[90px_1fr] gap-x-2 gap-y-0.5">
                  <dt className="text-subtle">Probed</dt><dd className="font-mono break-all">{r.http_url ? r.http_url.replace(/\./g, "[.]").replace(/^http/, "hxxp") : "—"}</dd>
                  <dt className="text-subtle">Ends at</dt><dd className="font-mono break-all">{r.final_url ? r.final_url.replace(/\./g, "[.]").replace(/^http/, "hxxp") : "—"}</dd>
                  <dt className="text-subtle">Note</dt><dd>{r.http_error ?? "—"}</dd>
                </dl>
              </div>
              <div>
                <p className="mb-1 font-semibold">DNS</p>
                <dl className="grid grid-cols-[90px_1fr] gap-x-2 gap-y-0.5">
                  <dt className="text-subtle">A</dt><dd className="font-mono break-all">{r.a_records.join(", ") || "—"}</dd>
                  <dt className="text-subtle">MX</dt><dd className="font-mono break-all">{r.mx_records.join(", ") || "—"}</dd>
                  <dt className="text-subtle">NS</dt><dd className="font-mono break-all">{r.ns_records.join(", ") || "—"}</dd>
                </dl>
                <p className="mt-3 mb-1 font-semibold">Registration</p>
                <dl className="grid grid-cols-[90px_1fr] gap-x-2 gap-y-0.5">
                  <dt className="text-subtle">Created</dt><dd>{formatDateTime(r.registered_at)}</dd>
                  <dt className="text-subtle">Expires</dt><dd>{formatDateTime(r.expires_at)}</dd>
                  <dt className="text-subtle">Registrar</dt><dd>{r.registrar ?? "—"}</dd>
                  <dt className="text-subtle">Source</dt><dd>{r.registration_source?.toUpperCase() ?? "—"}{r.registration_error && <span className="text-subtle"> · {r.registration_error}</span>}</dd>
                  <dt className="text-subtle">Certificate</dt><dd>{r.cert_seen_at ? `seen in CT ${formatRelative(r.cert_seen_at, now)}` : "—"}</dd>
                </dl>
              </div>
              <div>
                <p className="mb-1 font-semibold">Change history</p>
                {r.history.length === 0 ? <p className="text-subtle">No changes yet.</p> : (
                  <ol className="max-h-44 space-y-1 overflow-y-auto border-l pl-3">
                    {r.history.map((h, i) => <li key={i}><span className="text-subtle" title={formatDateTime(h.at)}>{formatRelative(h.at, now)}</span> · {h.change}</li>)}
                  </ol>
                )}
              </div>
            </div>
          </td>
        </tr>
      )}
    </Fragment>
  )
}

function lines(v: string): string[] {
  return v.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean)
}

function MonitorDialog({ monitor, onClose }: { monitor: BrandMonitor | null; onClose: () => void }) {
  const qc = useQueryClient()
  const [name, setName] = useState(monitor?.name ?? "")
  const [domains, setDomains] = useState(monitor?.domains.join("\n") ?? "")
  const [keywords, setKeywords] = useState(monitor?.keywords.join(", ") ?? "")
  const save = useMutation({
    mutationFn: () => {
      const body = { name: name.trim(), domains: lines(domains), keywords: lines(keywords) }
      return monitor ? api(`/brand/monitors/${monitor.id}`, { method: "PATCH", body }) : api("/brand/monitors", { method: "POST", body })
    },
    onSuccess: () => { toast.success(monitor ? "Brand updated; discovery runs again" : "Brand added; discovery starts within a minute"); void qc.invalidateQueries({ queryKey: ["brand"] }); onClose() },
    onError: (e) => toast.error(errorLines(e).join("; ")),
  })
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader><DialogTitle>{monitor ? "Edit brand" : "Add brand"}</DialogTitle>
          <DialogDescription>VEXORA looks for registered lookalikes of the official domains and for new certificates that contain the keywords.</DialogDescription></DialogHeader>
        <div className="grid gap-3 text-xs">
          <label className="grid gap-1 font-medium">Brand name<Input value={name} onChange={(e) => setName(e.target.value)} placeholder="Clarus IT" /></label>
          <label className="grid gap-1 font-medium">Official domains <span className="font-normal text-subtle">one per line, up to 10</span>
            <Textarea rows={3} className="font-mono text-xs" value={domains} onChange={(e) => setDomains(e.target.value)} placeholder={"example.co.id\nexample.com"} /></label>
          <label className="grid gap-1 font-medium">Keywords for certificate search <span className="font-normal text-subtle">optional, 4+ characters, comma separated</span>
            <Input value={keywords} onChange={(e) => setKeywords(e.target.value)} placeholder="examplebank, exampleid" /></label>
          <p className="text-[11px] text-subtle">Discovery sends DNS queries for a few hundred generated names per domain and searches crt.sh. Lookalikes that exist are probed over HTTPS/HTTP (never on private addresses) and looked up in RDAP or WHOIS.</p>
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>Cancel</Button>
          <Button disabled={!name.trim() || !lines(domains).length || save.isPending} onClick={() => save.mutate()}>{save.isPending && <Loader2 className="size-4 animate-spin" />} Save</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
