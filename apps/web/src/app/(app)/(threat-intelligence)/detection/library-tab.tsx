"use client"

import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import Link from "next/link"
import { useRouter } from "next/navigation"
import { Copy, ExternalLink, RefreshCw, Search, X } from "lucide-react"
import { useState } from "react"
import { toast } from "sonner"

import { ConfirmDialog } from "@/components/common/confirm-dialog"
import { Pagination } from "@/components/common/pagination"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Panel } from "@/components/ui/panel"
import { EmptyState, ErrorState, LoadingState } from "@/components/ui/states"
import { Switch } from "@/components/ui/switch"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { api } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import { formatDateTime, formatRelative } from "@/lib/format"
import { toastError, useDebounced } from "@/lib/hooks"
import type { Page } from "@/lib/types"
import { cn } from "@/lib/utils"
import { safeHref } from "@/lib/safe-href"

const PAGE_SIZE = 50
const LEVELS = ["critical", "high", "medium", "low", "informational"] as const
const STATUSES = ["stable", "test", "experimental"] as const
const NEED_LABEL: Record<string, string> = {
  windows_sysmon: "Windows Sysmon events",
  windows: "Windows event logs",
  linux_auditd: "Linux auditd events",
  any: "any events (keyword rule)",
  web: "web server / proxy access logs",
  linux: "Linux process and file events (ECS)",
  cloudtrail: "AWS CloudTrail events",
}
const VENDOR_LABEL: Record<string, string> = { wazuh: "Wazuh", elastic: "Elastic", splunk: "Splunk", qradar: "IBM QRadar", sentinel: "Microsoft Sentinel" }
const LEVEL_VARIANT = { critical: "critical", high: "high", medium: "warning", low: "info", informational: "outline" } as const

interface Siem { id: string; name: string; vendor: string; enabled: boolean; validated: boolean; index: string | null; archives: boolean | null; needs: Record<string, number>; checked_at: string | null; window: string; error: string | null }
interface LibSource { key: string; name: string; short: string; release: string; url: string; license: string; license_url: string | null; rules: number }
interface Meta { release: string; source: string; license: string; sources: LibSource[]; total: number; enabled: number; runnable: number; with_data: number; max_enabled: number; products: { product: string; rules: number }[]; siems: Siem[] }
interface RunInfo { hits_total: number; last_run_at: string | null; last_status: string | null; last_error: string | null; last_hit_at: string | null }
interface LibRow {
  id: string; source: string; sigma_id: string; title: string; level: string | null; upstream_status: string | null; logsource: Record<string, string>
  techniques: string[]; tactics: string[]; author: string | null; path: string; enabled: boolean
  for_my_siem: { runnable: boolean; data_available: boolean; need: string | null; reason: string | null }
  run: RunInfo | null
}
interface LibDetail extends LibRow {
  content: string; description: string | null; falsepositives: string[]; references: string[]; rule_date: string | null; rule_modified: string | null
  release: string; url: string; source_name: string; license: string; compiled: Record<string, string>; support: Record<string, { ok: boolean; reason: string | null }>
  runs: (RunInfo & { connector: string; last_hits: number })[]
  hits: { alert_id: string | null; source_ref: string; event_time: string | null; created_alert: boolean; at: string }[]
}
type Avail = "all" | "ready" | "nodata" | "unsupported"

function SiemStatus({ r }: { r: LibRow }) {
  const s = r.for_my_siem
  if (!s.runnable) return <Badge variant="planned" title={s.reason ?? ""}>not supported</Badge>
  if (!s.data_available) return <Badge variant="warning" title={`Needs ${NEED_LABEL[s.need ?? ""] ?? s.need}; none found in your SIEM in the last 7 days`}>no data yet</Badge>
  return <Badge variant="success">ready</Badge>
}

export function LibraryTab({ initialRule }: { initialRule: string | null }) {
  const { can } = useAuth()
  const manage = can("detection.manage")
  const qc = useQueryClient()
  const [q, setQ] = useState("")
  const [level, setLevel] = useState<string | null>(null)
  const [ustatus, setUstatus] = useState<string | null>(null)
  const [product, setProduct] = useState("")
  const [source, setSource] = useState("")
  const [avail, setAvail] = useState<Avail>("all")
  const [enabledF, setEnabledF] = useState<"all" | "on" | "off">("all")
  const [page, setPage] = useState(1)
  const [selected, setSelected] = useState<string | null>(initialRule)
  const [bulk, setBulk] = useState<null | { enable: boolean; matches: number }>(null)
  const search = useDebounced(q)
  const meta = useQuery({ queryKey: ["detection", "library", "meta"], queryFn: () => api<Meta>("/detection/library/meta") })
  const filters: Record<string, string> = {
    ...(search ? { q: search } : {}), ...(level ? { level } : {}), ...(ustatus ? { upstream_status: ustatus } : {}), ...(product ? { product } : {}), ...(source ? { source } : {}),
    ...(avail === "ready" ? { runnable: "true", data: "true" } : avail === "nodata" ? { runnable: "true", data: "false" } : avail === "unsupported" ? { runnable: "false" } : {}),
    ...(enabledF === "on" ? { enabled: "true" } : enabledF === "off" ? { enabled: "false" } : {}),
  }
  const list = useQuery({
    queryKey: ["detection", "library", filters, page], placeholderData: keepPreviousData,
    queryFn: () => api<Page<LibRow>>("/detection/library", { query: { page, page_size: PAGE_SIZE, ...filters } }),
  })
  const invalidate = () => void qc.invalidateQueries({ queryKey: ["detection", "library"] })
  const toggle = useMutation({
    mutationFn: ({ id, enabled }: { id: string; enabled: boolean }) => api(`/detection/library/${id}/enabled`, { method: "POST", body: { enabled } }),
    onSuccess: (_, v) => { invalidate(); toast.success(v.enabled ? "Rule enabled: it runs every 5 minutes" : "Rule disabled") },
    onError: (e) => toastError(e),
  })
  const bodyFilters = () => ({
    q: search || null, level: level ? [level] : null, upstream_status: ustatus ? [ustatus] : null, product: product || null, source: source || null,
    runnable: avail === "ready" || avail === "nodata" ? true : avail === "unsupported" ? false : null,
    data: avail === "ready" ? true : avail === "nodata" ? false : null,
    enabled: enabledF === "on" ? true : enabledF === "off" ? false : null,
  })
  async function prepareBulk(enable: boolean) {
    try {
      const r = await api<{ matches: number }>("/detection/library/bulk/preview", { method: "POST", body: { ...bodyFilters(), set_enabled: enable, expected: 0 } })
      if (r.matches === 0) { toast.info(enable ? "Nothing to enable: no matching runnable rule is disabled" : "Nothing to disable"); return }
      setBulk({ enable, matches: r.matches })
    } catch (e) { toastError(e) }
  }
  const reset = (f: () => void) => { f(); setPage(1) }
  const m = meta.data

  return (
    <div className="flex flex-col gap-4">
      {m && (
        <div className="grid gap-3 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.3fr)]">
          <div className="rounded-lg border bg-card p-3 text-xs" data-testid="library-meta">
            <p className="text-sm font-medium">Sigma rule library</p>
            <ul className="mt-1 space-y-0.5 text-muted-foreground" data-testid="library-sources">
              {m.sources.map((s) => (
                <li key={s.key}>
                  <button type="button" className={cn("font-medium hover:underline", source === s.key ? "text-primary" : "text-foreground")} onClick={() => reset(() => setSource(source === s.key ? "" : s.key))}>{s.name}</button>
                  {" "}· release {s.release} · {s.rules.toLocaleString()} rules ·{" "}
                  {s.license_url ? <a className="text-primary hover:underline" href={safeHref(s.license_url)} target="_blank" rel="noreferrer noopener">{s.license}</a> : s.license}
                </li>
              ))}
            </ul>
            <p className="mt-1 text-muted-foreground">{m.total.toLocaleString()} rules bundled with VEXORA (works offline). <span className="font-medium text-foreground">{m.runnable.toLocaleString()}</span> can run on your SIEM, <span className="font-medium text-foreground">{m.with_data.toLocaleString()}</span> have matching data today. <span className="font-medium text-foreground">{m.enabled}</span> enabled (max {m.max_enabled}).</p>
            <p className="mt-1 text-muted-foreground">Each rule keeps the licence of its source; authors are credited on every rule and every match. The agentic attack rules cover AI agent attack frameworks (ARTEX, PentAGI, HexStrike, CAI and others).</p>
            <p className="mt-1 text-muted-foreground">Enabled rules run every 5 minutes as read-only queries against your SIEM. A match on an event already in VEXORA is attached to that alert; any other match becomes a new &quot;Sigma:&quot; alert.</p>
          </div>
          <div className="rounded-lg border bg-card p-3 text-xs" data-testid="siem-data">
            <p className="mb-1 text-sm font-medium">Data in your SIEMs</p>
            {m.siems.length === 0 && <p className="text-muted-foreground">No SIEM connector configured (Wazuh, Elastic, Splunk, QRadar or Microsoft Sentinel).</p>}
            {m.siems.map((s) => (
              <div key={s.id} className="mb-2">
                <p className="flex items-center gap-2"><span className="font-medium">{s.name}</span>
                  <span className="text-subtle">{VENDOR_LABEL[s.vendor]} · {s.index ?? (s.error ? "check failed" : s.checked_at ? "no index found" : "not checked yet")}{s.checked_at && ` · ${s.window} · ${s.error ? "last attempt" : "checked"} ${formatRelative(s.checked_at)}`}</span>
                  {manage && s.validated && <RefreshButton id={s.id} onDone={invalidate} />}
                </p>
                {s.error ? <p className="text-sev-critical">{s.error}</p> : s.checked_at && (
                  <>
                    <p className="flex flex-wrap gap-x-3">
                      {Object.entries(s.needs).map(([k, n]) => (
                        <span key={k} className={n ? "text-sev-low" : "text-subtle"}>{n ? "✓" : "✗"} {NEED_LABEL[k] ?? k}{n ? ` (${n.toLocaleString()})` : ""}</span>
                      ))}
                    </p>
                    {s.vendor === "wazuh" && !s.archives && <p className="mt-0.5 text-sev-medium">Archives index not enabled: rules only see events Wazuh already alerted on. Enable <code className="font-mono">logall_json</code> and the wazuh-archives index pattern for full coverage.</p>}
                    {"windows" in s.needs && !s.needs.windows && <p className="mt-0.5 text-muted-foreground">No Windows events: most SigmaHQ rules (Windows/Sysmon) cannot match until Windows hosts report (Sysmon recommended).</p>}
                    {s.vendor === "sentinel" && <p className="mt-0.5 text-muted-foreground">Checked per table / ASIM parser that library rules query.</p>}
                  </>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_340px] 2xl:grid-cols-[minmax(0,1fr)_460px]">
        <div className="min-w-0 rounded-lg border bg-card">
          <div className="flex flex-col gap-2 border-b p-2">
            <div className="grid gap-2 sm:grid-cols-2 2xl:grid-cols-[minmax(0,1.4fr)_repeat(4,minmax(0,1fr))]">
              <div className="relative min-w-0 sm:col-span-2 2xl:col-span-1">
                <Search className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-subtle" aria-hidden />
                <Input aria-label="Search library" placeholder="Search rules" title="Searches title, description, path and rule id" className="h-8 pl-8 text-xs" value={q} onChange={(e) => reset(() => setQ(e.target.value))} />
              </div>
              <select aria-label="Availability filter" className="h-8 w-full min-w-0 truncate rounded-md border bg-background px-2 text-xs" value={avail} onChange={(e) => reset(() => setAvail(e.target.value as Avail))}>
                <option value="all">All rules</option>
                <option value="ready">Ready: runs on my SIEM, data present</option>
                <option value="nodata">Runs on my SIEM, no data yet</option>
                <option value="unsupported">Not supported on my SIEM</option>
              </select>
              <select aria-label="Enabled filter" className="h-8 w-full min-w-0 truncate rounded-md border bg-background px-2 text-xs" value={enabledF} onChange={(e) => reset(() => setEnabledF(e.target.value as typeof enabledF))}>
                <option value="all">On and off</option><option value="on">On only</option><option value="off">Off only</option>
              </select>
              <select aria-label="Product filter" className="h-8 w-full min-w-0 truncate rounded-md border bg-background px-2 text-xs" value={product} onChange={(e) => reset(() => setProduct(e.target.value))}>
                <option value="">Any log source</option>
                {m?.products.map((p) => <option key={p.product} value={p.product}>{p.product} ({p.rules})</option>)}
              </select>
              <select aria-label="Source filter" className="h-8 w-full min-w-0 truncate rounded-md border bg-background px-2 text-xs" value={source} onChange={(e) => reset(() => setSource(e.target.value))}>
                <option value="">All sources</option>
                {m?.sources.map((s) => <option key={s.key} value={s.key}>{s.short} ({s.rules})</option>)}
              </select>
            </div>
            <div className="flex flex-wrap items-center gap-1">
              {[null, ...LEVELS].map((l) => <button key={l ?? "all"} type="button" aria-pressed={level === l} onClick={() => reset(() => setLevel(l))} className={cn("rounded-md px-2 py-1 text-xs capitalize", level === l ? "bg-secondary text-foreground" : "text-muted-foreground hover:bg-muted")}>{l ?? "any level"}</button>)}
              <span className="mx-1 text-subtle">|</span>
              {[null, ...STATUSES].map((s) => <button key={s ?? "all"} type="button" aria-pressed={ustatus === s} onClick={() => reset(() => setUstatus(s))} className={cn("rounded-md px-2 py-1 text-xs", ustatus === s ? "bg-secondary text-foreground" : "text-muted-foreground hover:bg-muted")}>{s ?? "any maturity"}</button>)}
              {manage && (
                <span className="ml-auto flex gap-1">
                  <Button size="xs" variant="outline" onClick={() => prepareBulk(true)}>Enable all matching</Button>
                  <Button size="xs" variant="ghost" onClick={() => prepareBulk(false)}>Disable all matching</Button>
                </span>
              )}
            </div>
          </div>
          {list.isPending ? <LoadingState /> : list.isError ? <ErrorState error={list.error} /> :
            list.data.items.length === 0 ? <EmptyState title="No rules match these filters" /> : (
              <>
                <div data-testid="library-table">
                  <Table className="table-fixed">
                    <TableHeader><TableRow><TableHead className="w-14">On</TableHead><TableHead>Rule</TableHead><TableHead className="w-[88px]">Level</TableHead><TableHead className="w-[104px]">My SIEM</TableHead><TableHead className="w-[72px] text-right">Matches</TableHead></TableRow></TableHeader>
                    <TableBody>
                      {list.data.items.map((r) => (
                        <TableRow key={r.id} className={cn("cursor-pointer", selected === r.id && "bg-muted/70")} onClick={() => setSelected(r.id)}>
                          <TableCell onClick={(e) => e.stopPropagation()}>
                            <Switch size="sm" aria-label={`${r.enabled ? "Disable" : "Enable"} ${r.title}`} checked={r.enabled}
                              disabled={!manage || toggle.isPending || (!r.enabled && !r.for_my_siem.runnable)}
                              onCheckedChange={(v) => toggle.mutate({ id: r.id, enabled: v })} />
                          </TableCell>
                          <TableCell className="min-w-0 whitespace-normal">
                            <span className="block truncate font-medium" title={r.title}>{r.source === "agentic" && <Badge variant="ai" className="mr-1">agentic</Badge>}{r.title}</span>
                            <span className="block truncate text-[11px] text-subtle">
                              <span className="font-mono text-muted-foreground">{Object.values(r.logsource).join(" / ")}</span>
                              {" · "}{r.author ?? "unknown"} · {r.upstream_status}{r.techniques.length > 0 && ` · ${r.techniques.slice(0, 3).join(", ")}`}
                            </span>
                          </TableCell>
                          <TableCell>{r.level && <Badge variant={LEVEL_VARIANT[r.level as keyof typeof LEVEL_VARIANT] ?? "outline"} className="capitalize">{r.level}</Badge>}</TableCell>
                          <TableCell><SiemStatus r={r} /></TableCell>
                          <TableCell className="tabular text-right text-xs">
                            {r.run ? <>{r.run.hits_total}{r.run.last_status === "noisy" && <Badge variant="warning" className="ml-1">noisy</Badge>}{r.run.last_status === "error" && <Badge variant="critical" className="ml-1">error</Badge>}</> : <span className="text-subtle">—</span>}
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </div>
                <Pagination page={page} pageSize={PAGE_SIZE} total={list.data.total} onPage={setPage} />
              </>
            )}
        </div>
        <div className="xl:sticky xl:top-4 xl:self-start">
          {selected ? <LibraryRulePanel id={selected} onClose={() => setSelected(null)} onToggle={(enabled) => toggle.mutate({ id: selected, enabled })} busy={toggle.isPending} />
            : <div className="rounded-lg border border-dashed bg-card px-5 py-8 text-center text-xs text-muted-foreground">Select a rule to see its logic, author, references and matches.</div>}
        </div>
      </div>

      <ConfirmDialog open={bulk !== null} onOpenChange={(o) => !o && setBulk(null)}
        title={bulk?.enable ? `Enable ${bulk.matches} rules?` : `Disable ${bulk?.matches} rules?`}
        description={bulk?.enable ? `The ${bulk.matches} runnable rules matching your filters will run every 5 minutes against your SIEM (read-only queries). Rules without matching data cost little but cannot fire. Review noisy rules after the first cycles.` : "They stop running at the next cycle. Existing alerts are kept."}
        confirmLabel={bulk?.enable ? "Enable" : "Disable"}
        onConfirm={async () => {
          try {
            const r = await api<{ changed: number }>("/detection/library/bulk", { method: "POST", body: { ...bodyFilters(), set_enabled: bulk!.enable, expected: bulk!.matches } })
            toast.success(`${r.changed} rules ${bulk!.enable ? "enabled" : "disabled"}`); invalidate(); setBulk(null)
          } catch (e) { toastError(e) }
        }} />
    </div>
  )
}

function RefreshButton({ id, onDone }: { id: string; onDone: () => void }) {
  const m = useMutation({ mutationFn: () => api(`/detection/siems/${id}/refresh`, { method: "POST" }), onSuccess: onDone, onError: (e) => toastError(e) })
  return <Button size="icon-xs" variant="ghost" aria-label="Re-check data" disabled={m.isPending} onClick={() => m.mutate()}><RefreshCw className={cn("size-3", m.isPending && "animate-spin")} /></Button>
}

function LibraryRulePanel({ id, onClose, onToggle, busy }: { id: string; onClose: () => void; onToggle: (v: boolean) => void; busy: boolean }) {
  const { can } = useAuth()
  const router = useRouter()
  const q = useQuery({ queryKey: ["detection", "library", "rule", id], queryFn: () => api<LibDetail>(`/detection/library/${id}`) })
  const clone = useMutation({
    mutationFn: () => api<{ id: string }>(`/detection/library/${id}/clone`, { method: "POST" }),
    onSuccess: (r) => { toast.success("Copied as a draft custom rule"); router.push(`/detection/rules/${r.id}`) },
    onError: (e) => toastError(e),
  })
  if (q.isPending) return <Panel title="Loading…"><LoadingState /></Panel>
  if (q.isError) return <Panel title="Rule"><ErrorState error={q.error} /></Panel>
  const r = q.data
  const vendors = Object.keys(VENDOR_LABEL)
  return (
    <Panel title={r.title} description={`${r.source_name} ${r.release} · ${r.upstream_status}`} actions={<Button size="icon-xs" variant="ghost" aria-label="Close" onClick={onClose}><X className="size-3.5" /></Button>}>
      <div className="max-h-[75vh] space-y-3 overflow-y-auto text-xs" data-testid="library-rule">
        <div className="flex flex-wrap items-center gap-2">
          {can("detection.manage") && (
            <label className="flex items-center gap-2"><Switch checked={r.enabled} disabled={busy || (!r.enabled && !r.for_my_siem.runnable)} onCheckedChange={onToggle} /> {r.enabled ? "Enabled" : "Disabled"}</label>
          )}
          <SiemStatus r={r} />
          {can("detection.manage") && <Button size="xs" variant="outline" disabled={clone.isPending} onClick={() => clone.mutate()}><Copy className="size-3" /> Copy to edit</Button>}
        </div>
        {!r.for_my_siem.runnable && <p className="text-muted-foreground">Cannot run on your SIEM: {r.for_my_siem.reason}.</p>}
        {r.for_my_siem.runnable && !r.for_my_siem.data_available && <p className="text-sev-medium">Needs {NEED_LABEL[r.for_my_siem.need ?? ""] ?? r.for_my_siem.need}; none were found in your SIEM in the last 7 days, so it cannot fire yet.</p>}
        <p><span className="text-subtle">Author: </span>{r.author ?? "unknown"} · <a className="text-primary hover:underline" href={safeHref(r.url)} target="_blank" rel="noreferrer noopener">rule on GitHub <ExternalLink className="inline size-3" /></a> · {r.license}</p>
        {r.description && <p className="text-muted-foreground">{r.description}</p>}
        {r.falsepositives.length > 0 && <p><span className="text-subtle">False positives: </span>{r.falsepositives.join("; ")}</p>}
        {r.techniques.length > 0 && <p><span className="text-subtle">ATT&amp;CK: </span><span className="font-mono">{r.techniques.join(", ")}</span></p>}
        {r.runs.length > 0 && (
          <div><p className="mb-0.5 font-medium">Runs</p>
            {r.runs.map((x) => (
              <p key={x.connector}>{x.connector}: {x.last_status ?? "—"} · {x.hits_total} matches total{x.last_run_at && ` · last run ${formatRelative(x.last_run_at)}`}
                {x.last_error && <span className="block text-sev-medium">{x.last_error}</span>}</p>
            ))}</div>
        )}
        {r.hits.length > 0 && (
          <div><p className="mb-0.5 font-medium">Recent matches</p>
            <ul className="space-y-0.5">{r.hits.map((h) => (
              <li key={h.source_ref}>{h.alert_id ? <Link className="text-primary hover:underline" href={`/alerts/${h.alert_id}`}>{h.created_alert ? "new alert" : "existing alert"}</Link> : "—"} <span className="text-subtle">· {h.event_time ? formatDateTime(h.event_time) : formatRelative(h.at)}</span></li>
            ))}</ul></div>
        )}
        <div><p className="mb-0.5 font-medium">Rule</p>
          <pre className="max-h-72 overflow-auto rounded-sm border bg-muted p-2 font-mono text-[11px] whitespace-pre">{r.content}</pre></div>
        <div data-testid="compiled-queries"><p className="mb-0.5 font-medium">Query per SIEM</p>
          {vendors.map((v) => (
            <div key={v} className="mb-1.5">
              <p className="text-subtle">{VENDOR_LABEL[v] ?? v}{!r.compiled[v] && <> · not supported: {r.support[v]?.reason}</>}</p>
              {r.compiled[v] && <pre className="max-h-32 overflow-auto rounded-sm border bg-muted p-2 font-mono text-[11px] whitespace-pre-wrap">{r.compiled[v]}</pre>}
            </div>
          ))}
          {vendors.includes("wazuh") && <p className="mt-0.5 text-subtle">Wazuh keyword fields match case-sensitively, while Sigma intends case-insensitive matching: some variants may be missed.</p>}</div>
        {r.references.length > 0 && <div><p className="mb-0.5 font-medium">References</p><ul>{r.references.map((u) => <li key={u} className="truncate"><a className="text-primary hover:underline" href={safeHref(u)} target="_blank" rel="noreferrer noopener">{u}</a></li>)}</ul></div>}
      </div>
    </Panel>
  )
}
