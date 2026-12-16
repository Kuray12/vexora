"use client"

import { keepPreviousData, useQuery } from "@tanstack/react-query"
import Link from "next/link"
import { Search, X } from "lucide-react"
import { useState } from "react"

import { SeverityBadge } from "@/components/soc-operations/alerts/severity-badge"
import { Pagination } from "@/components/common/pagination"
import { PageHeader } from "@/components/layout/page-header"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Panel } from "@/components/ui/panel"
import { StatTile } from "@/components/ui/stat-tile"
import { EmptyState, ErrorState, LoadingState } from "@/components/ui/states"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { api } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import { formatDateTime, formatRelative } from "@/lib/format"
import { useDebounced } from "@/lib/hooks"
import { PRIORITY_VARIANT, type CveRow, type VulnStats } from "@/lib/intel"
import type { Page } from "@/lib/types"
import { cn } from "@/lib/utils"
import { safeHref } from "@/lib/safe-href"

const PAGE_SIZE = 50
const PRIORITIES = ["urgent", "high", "medium", "low"] as const

interface Finding { id: string; asset: string; os: string | null; cve: string; package_name: string; package_version: string; severity: string; cvss_score: number | null; detected_at: string | null; status: string; reference: string | null }
interface AssetRow { asset: string; os: string | null; findings: number; cves: number; critical: number; high: number; kev: number }

export function VulnerabilitiesView() {
  const { can } = useAuth()
  const [tab, setTab] = useState<"cves" | "assets">("cves")
  const [prio, setPrio] = useState<string | null>(null)
  const [kevOnly, setKevOnly] = useState(false)
  const [q, setQ] = useState("")
  const [asset, setAsset] = useState<string | null>(null)
  const [cve, setCve] = useState<string | null>(null)
  const [page, setPage] = useState(1)
  const search = useDebounced(q)
  const stats = useQuery({ queryKey: ["vulns", "stats"], queryFn: () => api<VulnStats>("/vulnerabilities/stats") })
  const cves = useQuery({
    queryKey: ["vulns", "cves", { prio, kevOnly, search, asset, page }], enabled: tab === "cves", placeholderData: keepPreviousData,
    queryFn: () => api<Page<CveRow>>("/vulnerabilities/cves", { query: {
      page, page_size: PAGE_SIZE, ...(prio ? { priority: prio } : {}), ...(kevOnly ? { kev_only: "true" } : {}),
      ...(search ? { q: search } : {}), ...(asset ? { asset } : {}) } }),
  })
  const assets = useQuery({
    queryKey: ["vulns", "assets", page], enabled: tab === "assets", placeholderData: keepPreviousData,
    queryFn: () => api<Page<AssetRow>>("/vulnerabilities/assets", { query: { page, page_size: PAGE_SIZE } }),
  })
  const findings = useQuery({
    queryKey: ["vulns", "findings", cve], enabled: !!cve,
    queryFn: () => api<Page<Finding>>("/vulnerabilities/findings", { query: { cve: cve!, page_size: 100 } }),
  })
  const s = stats.data
  const reset = (f: () => void) => { f(); setPage(1) }

  return (
    <>
      <PageHeader title="Vulnerabilities"
        description="Findings from the SIEM's vulnerability detector (Wazuh), enriched with CISA KEV and FIRST EPSS when those public feeds are enabled. Priority is a documented rule, not a vendor score." />
      <div className="mb-4 grid grid-cols-2 gap-3 lg:grid-cols-4">
        <StatTile label="Urgent (known exploited)" value={s?.by_priority.urgent ?? null} tone="critical" hint="CVEs in CISA KEV" />
        <StatTile label="High priority" value={s?.by_priority.high ?? null} tone="high" hint="EPSS ≥ 10% or CVSS ≥ 9" />
        <StatTile label="Active findings" value={s?.active_findings ?? null} hint={s ? `${s.cves} CVEs` : undefined} />
        <StatTile label="Affected assets" value={s?.assets ?? null} />
      </div>
      {s && (
        <div className="mb-4 flex flex-col gap-1 rounded-md border bg-muted/50 px-3 py-2 text-xs" data-testid="vuln-sources">
          {s.sources.length === 0 && <p className="text-muted-foreground">No Wazuh connector configured; vulnerability data comes from the Wazuh vulnerability detector.</p>}
          {s.sources.map((src) => (
            <p key={src.id}>
              <span className="font-medium">{src.name}</span>:{" "}
              {src.error ? <span className="text-sev-critical">{src.error}</span>
                : src.last_snapshot_at ? <>last snapshot {formatRelative(src.last_snapshot_at)}{src.last && <> · {src.last.findings_seen} findings{src.last.complete ? "" : " (incomplete read)"}</>}</>
                  : <span className="text-muted-foreground">not imported yet (runs every 6 h after a successful sync)</span>}
            </p>
          ))}
          <p className="text-muted-foreground">
            Enrichment: CISA KEV {s.enrichment.kev_enabled ? (s.enrichment.kev ? `updated ${formatRelative(s.enrichment.kev)}` : "enabled, not synced yet") : "not enabled"} ·
            FIRST EPSS {s.enrichment.epss_enabled ? (s.enrichment.epss ? `updated ${formatRelative(s.enrichment.epss)}` : "enabled, not synced yet") : "not enabled"} ·
            NVD (NIST) {s.enrichment.nvd_enabled ? (s.enrichment.nvd ? `updated ${formatRelative(s.enrichment.nvd)}` : "enabled, not synced yet") : "not enabled"}
            {(!s.enrichment.kev_enabled || !s.enrichment.epss_enabled || !s.enrichment.nvd_enabled) && can("integrations.create") && <> · <Link className="text-primary hover:underline" href="/integrations/threat-intel">enable public feeds</Link></>}
          </p>
        </div>
      )}
      <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_420px]">
        <div className="min-w-0 rounded-lg border bg-card">
          <div className="flex flex-col gap-2 border-b p-2 lg:flex-row lg:flex-wrap lg:items-center">
            <div className="flex gap-1" role="tablist" aria-label="View">
              {(["cves", "assets"] as const).map((t) => (
                <button key={t} type="button" role="tab" aria-selected={tab === t} onClick={() => reset(() => setTab(t))}
                  className={cn("rounded-md px-2.5 py-1 text-xs", tab === t ? "bg-primary text-primary-foreground" : "text-muted-foreground hover:bg-muted")}>{t === "cves" ? "By CVE" : "By asset"}</button>
              ))}
            </div>
            {tab === "cves" && (
              <>
                <div className="flex flex-wrap gap-1" role="group" aria-label="Priority filter">
                  {[null, ...PRIORITIES].map((p) => (
                    <button key={p ?? "all"} type="button" aria-pressed={prio === p} onClick={() => reset(() => setPrio(p))}
                      className={cn("rounded-md px-2 py-1 text-xs capitalize", prio === p ? "bg-secondary text-foreground" : "text-muted-foreground hover:bg-muted")}>{p ?? "all"}</button>
                  ))}
                </div>
                <label className="flex items-center gap-1 text-xs text-muted-foreground"><input type="checkbox" checked={kevOnly} onChange={(e) => reset(() => setKevOnly(e.target.checked))} /> KEV only</label>
                {asset && <Badge variant="outline">asset: {asset}<button type="button" aria-label="Clear asset" onClick={() => reset(() => setAsset(null))}><X className="size-3" /></button></Badge>}
                <div className="relative lg:ml-auto lg:w-56">
                  <Search className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-subtle" aria-hidden />
                  <Input aria-label="Search vulnerabilities" placeholder="CVE, package or asset" className="h-8 pl-8 text-xs" value={q} onChange={(e) => reset(() => setQ(e.target.value))} />
                </div>
              </>
            )}
          </div>
          {tab === "cves" ? (
            cves.isPending ? <LoadingState /> : cves.isError ? <ErrorState error={cves.error} /> :
              cves.data.items.length === 0 ? <EmptyState title="No vulnerability findings">{s?.active_findings ? "Nothing matches these filters." : "No data imported from the vulnerability detector yet."}</EmptyState> : (
                <>
                  <div className="overflow-x-auto" data-testid="cve-table">
                    <Table>
                      <TableHeader><TableRow><TableHead>CVE</TableHead><TableHead>Priority</TableHead><TableHead>Severity</TableHead><TableHead className="text-right">CVSS</TableHead><TableHead className="text-right">EPSS</TableHead><TableHead className="text-right">Assets</TableHead><TableHead>Packages</TableHead></TableRow></TableHeader>
                      <TableBody>
                        {cves.data.items.map((v) => (
                          <TableRow key={v.cve} className={cn("cursor-pointer", cve === v.cve && "bg-muted/70")} onClick={() => setCve(v.cve)}>
                            <TableCell className="font-mono text-xs">{v.cve}{v.kev && <Badge variant="critical" className="ml-1.5">KEV</Badge>}</TableCell>
                            <TableCell><Badge variant={PRIORITY_VARIANT[v.priority]} className="capitalize">{v.priority}</Badge></TableCell>
                            <TableCell><SeverityBadge severity={v.severity} /></TableCell>
                            <TableCell className="tabular text-right text-xs">{v.cvss?.toFixed(1) ?? "—"}</TableCell>
                            <TableCell className="tabular text-right text-xs">{v.epss != null ? `${(v.epss * 100).toFixed(1)}%` : "—"}</TableCell>
                            <TableCell className="tabular text-right text-xs">{v.assets}</TableCell>
                            <TableCell className="max-w-48 truncate font-mono text-[11px] text-muted-foreground">{v.packages.join(", ")}</TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  </div>
                  <Pagination page={page} pageSize={PAGE_SIZE} total={cves.data.total} onPage={setPage} />
                </>
              )
          ) : (
            assets.isPending ? <LoadingState /> : assets.isError ? <ErrorState error={assets.error} /> :
              assets.data.items.length === 0 ? <EmptyState title="No asset with active findings" /> : (
                <>
                  <div className="overflow-x-auto">
                    <Table>
                      <TableHeader><TableRow><TableHead>Asset</TableHead><TableHead>OS</TableHead><TableHead className="text-right">KEV</TableHead><TableHead className="text-right">Critical</TableHead><TableHead className="text-right">High</TableHead><TableHead className="text-right">CVEs</TableHead><TableHead /></TableRow></TableHeader>
                      <TableBody>
                        {assets.data.items.map((a) => (
                          <TableRow key={a.asset}>
                            <TableCell className="font-mono text-xs">{a.asset}</TableCell>
                            <TableCell className="text-xs text-muted-foreground">{a.os ?? "—"}</TableCell>
                            <TableCell className={cn("tabular text-right text-xs", a.kev && "font-semibold text-sev-critical")}>{a.kev}</TableCell>
                            <TableCell className="tabular text-right text-xs">{a.critical}</TableCell>
                            <TableCell className="tabular text-right text-xs">{a.high}</TableCell>
                            <TableCell className="tabular text-right text-xs">{a.cves}</TableCell>
                            <TableCell><Button size="xs" variant="ghost" onClick={() => { setAsset(a.asset); setTab("cves"); setPage(1) }}>CVEs</Button></TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  </div>
                  <Pagination page={page} pageSize={PAGE_SIZE} total={assets.data.total} onPage={setPage} />
                </>
              )
          )}
        </div>
        <div className="xl:sticky xl:top-4 xl:self-start">
          {!cve ? <div className="rounded-lg border border-dashed bg-card px-5 py-8 text-center text-xs text-muted-foreground">Select a CVE to see where it is installed and why it is prioritised.</div> : (
            <CvePanel row={cves.data?.items.find((x) => x.cve === cve)} cve={cve} findings={findings.data?.items} loading={findings.isPending} onClose={() => setCve(null)} />
          )}
        </div>
      </div>
    </>
  )
}

function CvePanel({ row, cve, findings, loading, onClose }: { row?: CveRow; cve: string; findings?: Finding[]; loading: boolean; onClose: () => void }) {
  return (
    <Panel title={cve} actions={<Button size="icon-xs" variant="ghost" aria-label="Close" onClick={onClose}><X className="size-3.5" /></Button>}>
      {row && (
        <div className="space-y-2 text-xs">
          <p className="flex flex-wrap gap-1"><Badge variant={PRIORITY_VARIANT[row.priority]} className="capitalize">{row.priority} priority</Badge><SeverityBadge severity={row.severity} />{row.kev && <Badge variant="critical">CISA KEV</Badge>}</p>
          {row.description && <p className="text-muted-foreground">{row.description}</p>}
          <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1">
            <dt className="text-subtle">CVSS</dt><dd>{row.cvss ?? "—"}</dd>
            <dt className="text-subtle">EPSS</dt><dd>{row.epss != null ? `${(row.epss * 100).toFixed(2)}% (percentile ${((row.epss_percentile ?? 0) * 100).toFixed(0)})` : "not available"}</dd>
            {row.kev && <><dt className="text-subtle">KEV added</dt><dd>{formatDateTime(row.kev_date_added)}</dd>
              <dt className="text-subtle">KEV due date</dt><dd>{formatDateTime(row.kev_due_date)}</dd>
              <dt className="text-subtle">Ransomware use</dt><dd>{row.kev_ransomware ?? "—"}</dd></>}
          </dl>
          {row.kev_required_action && <p><span className="text-subtle">Required action (CISA): </span>{row.kev_required_action}</p>}
          <div className="rounded-sm border px-2 py-1.5" data-testid="nvd-record">
            <p className="mb-1 font-medium">NVD (NIST)</p>
            {!row.nvd ? <p className="text-muted-foreground">Not fetched yet{" "}(enable the NVD source; existing CVEs are filled in gradually).</p>
              : !row.nvd.found ? <p className="text-muted-foreground">No NVD record for this id (checked {formatRelative(row.nvd.fetched_at)}).</p> : (
              <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1">
                <dt className="text-subtle">CVSS {row.nvd.cvss_version}</dt><dd>{row.nvd.cvss_score ?? "—"} {row.nvd.severity && <span className="capitalize text-muted-foreground">({row.nvd.severity})</span>}</dd>
                {row.nvd.cvss_vector && <><dt className="text-subtle">Vector</dt><dd className="font-mono text-[11px] break-all">{row.nvd.cvss_vector}</dd></>}
                {row.nvd.cwe.length > 0 && <><dt className="text-subtle">Weakness</dt><dd>{row.nvd.cwe.join(", ")}</dd></>}
                <dt className="text-subtle">Status</dt><dd>{row.nvd.status ?? "—"}</dd>
                <dt className="text-subtle">Published</dt><dd>{formatDateTime(row.nvd.published)}</dd>
                <dt className="text-subtle">Modified</dt><dd>{formatDateTime(row.nvd.last_modified)}</dd>
              </dl>
            )}
            {row.nvd?.references.length ? (
              <ul className="mt-1 space-y-0.5">{row.nvd.references.slice(0, 5).map((u) => (
                <li key={u} className="truncate"><a className="text-primary hover:underline" href={safeHref(u)} target="_blank" rel="noreferrer noopener">{u}</a></li>
              ))}</ul>
            ) : null}
          </div>
        </div>
      )}
      <p className="mt-3 mb-1 text-xs font-medium text-subtle">Installed on</p>
      {loading ? <LoadingState /> : (
        <ul className="max-h-72 space-y-1 overflow-y-auto text-xs">
          {findings?.map((f) => (
            <li key={f.id} className="flex flex-wrap items-center gap-1.5">
              <span className="font-mono">{f.asset}</span><span className="text-muted-foreground">{f.package_name} {f.package_version}</span>
              {f.detected_at && <span className="text-subtle">· detected {formatRelative(f.detected_at)}</span>}
            </li>
          ))}
        </ul>
      )}
      <a className="mt-3 inline-block text-xs text-primary hover:underline" href={`https://nvd.nist.gov/vuln/detail/${cve}`} target="_blank" rel="noreferrer noopener">NVD entry ↗</a>
    </Panel>
  )
}
