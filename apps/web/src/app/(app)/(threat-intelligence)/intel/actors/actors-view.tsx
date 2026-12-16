"use client"

import { keepPreviousData, useQuery } from "@tanstack/react-query"
import Link from "next/link"
import { useSearchParams } from "next/navigation"
import { Search, X } from "lucide-react"
import { useState } from "react"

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
import { ACTOR_KIND_LABEL, type ActorDetail, type ActorFacets, type ActorKind, type ActorRow } from "@/lib/detection"
import { formatDateTime, formatRelative } from "@/lib/format"
import { useDebounced } from "@/lib/hooks"
import type { Page } from "@/lib/types"
import { cn } from "@/lib/utils"
import { safeHref } from "@/lib/safe-href"

const PAGE_SIZE = 50
const KINDS = Object.keys(ACTOR_KIND_LABEL) as ActorKind[]

function Targets({ t }: { t: ActorRow["targets"] }) {
  const all = [...(t.sector ?? []), ...(t.country ?? []), ...(t.region ?? [])]
  if (!all.length) return <span className="text-subtle">—</span>
  return <span className="line-clamp-1 text-xs text-muted-foreground" title={all.join(", ")}>{all.slice(0, 4).join(", ")}{all.length > 4 && ` +${all.length - 4}`}</span>
}

export function ActorsView() {
  const params = useSearchParams()
  const [kind, setKind] = useState<ActorKind | null>(null)
  const [q, setQ] = useState("")
  const [sighted, setSighted] = useState(false)
  const [target, setTarget] = useState<string | null>(params.get("target"))
  const [technique, setTechnique] = useState<string | null>(params.get("technique"))
  const [page, setPage] = useState(1)
  const [selected, setSelected] = useState<string | null>(params.get("id"))
  const search = useDebounced(q)
  const facets = useQuery({ queryKey: ["actors", "facets"], queryFn: () => api<ActorFacets>("/threat-intel/actors/facets") })
  const list = useQuery({
    queryKey: ["actors", { kind, search, sighted, target, technique, page }], placeholderData: keepPreviousData,
    queryFn: () => api<Page<ActorRow>>("/threat-intel/actors", { query: {
      page, page_size: PAGE_SIZE, ...(kind ? { kind } : {}), ...(search ? { q: search } : {}),
      ...(sighted ? { sighted: "true" } : {}), ...(target ? { target } : {}), ...(technique ? { technique } : {}) } }),
  })
  const f = facets.data
  const total = f ? Object.values(f.by_kind).reduce((a, b) => a + b, 0) : null
  const reset = (fn: () => void) => { fn(); setPage(1) }

  return (
    <>
      <PageHeader title="Threat Actors"
        description="Intrusion sets, threat actors, campaigns and malware as published by your threat intelligence sources, with the ATT&CK techniques and targets the source attributes to them. Attribution is the source's assessment, not VEXORA's." />
      <div className="mb-4 grid grid-cols-2 gap-3 lg:grid-cols-4">
        <StatTile label="Seen in your alerts" value={f?.sighted ?? null} tone="critical" hint="an attributed indicator matches an entity" />
        <StatTile label="Intrusion sets / actors" value={f ? f.by_kind.intrusion_set + f.by_kind.threat_actor : null} />
        <StatTile label="Campaigns" value={f?.by_kind.campaign ?? null} />
        <StatTile label="Malware" value={f?.by_kind.malware ?? null} />
      </div>
      {total === 0 && (
        <div className="mb-4 rounded-md border bg-muted/50 px-3 py-2 text-xs text-muted-foreground">
          No adversary context imported yet. It comes from an OpenCTI source with &quot;Import threat actors and ATT&amp;CK context&quot; enabled; the first import runs in stages over several syncs.
        </div>
      )}
      <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_440px]">
        <div className="min-w-0 rounded-lg border bg-card">
          <div className="flex flex-col gap-2 border-b p-2 lg:flex-row lg:flex-wrap lg:items-center">
            <div className="flex flex-wrap gap-1" role="group" aria-label="Kind filter">
              {[null, ...KINDS].map((k) => (
                <button key={k ?? "all"} type="button" aria-pressed={kind === k} onClick={() => reset(() => setKind(k))}
                  className={cn("rounded-md px-2 py-1 text-xs", kind === k ? "bg-primary text-primary-foreground" : "text-muted-foreground hover:bg-muted")}>{k ? ACTOR_KIND_LABEL[k] : "All"}</button>
              ))}
            </div>
            <label className="flex items-center gap-1 text-xs text-muted-foreground"><input type="checkbox" checked={sighted} onChange={(e) => reset(() => setSighted(e.target.checked))} /> Seen in my alerts</label>
            <select aria-label="Target filter" className="h-8 max-w-48 rounded-md border bg-background px-2 text-xs" value={target ?? ""} onChange={(e) => reset(() => setTarget(e.target.value || null))}>
              <option value="">Any target</option>
              {f?.targets.map((t) => <option key={`${t.kind}:${t.value}`} value={t.value}>{t.value} ({t.kind}, {t.actors})</option>)}
              {target && !f?.targets.some((t) => t.value === target) && <option value={target}>{target}</option>}
            </select>
            {technique && <Badge variant="outline">uses {technique}<button type="button" aria-label="Clear technique" onClick={() => reset(() => setTechnique(null))}><X className="size-3" /></button></Badge>}
            <div className="relative lg:ml-auto lg:w-56">
              <Search className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-subtle" aria-hidden />
              <Input aria-label="Search actors" placeholder="Name or alias" className="h-8 pl-8 text-xs" value={q} onChange={(e) => reset(() => setQ(e.target.value))} />
            </div>
          </div>
          {list.isPending ? <LoadingState /> : list.isError ? <ErrorState error={list.error} /> :
            list.data.items.length === 0 ? <EmptyState title="No actors match these filters" /> : (
              <>
                <div className="overflow-x-auto" data-testid="actor-table">
                  <Table>
                    <TableHeader><TableRow><TableHead>Name</TableHead><TableHead>Kind</TableHead><TableHead>Targets</TableHead><TableHead className="text-right">Techniques</TableHead><TableHead className="text-right">IOCs</TableHead><TableHead>Last seen</TableHead></TableRow></TableHeader>
                    <TableBody>
                      {list.data.items.map((a) => (
                        <TableRow key={a.id} className={cn("cursor-pointer", selected === a.id && "bg-muted/70")} onClick={() => setSelected(a.id)}>
                          <TableCell className="max-w-64">
                            <span className="font-medium">{a.name}</span>
                            {a.sighted_entities > 0 && <Badge variant="critical" className="ml-1.5" title="An indicator attributed to this actor matches an entity in your alerts">seen ({a.sighted_entities})</Badge>}
                            {a.aliases.length > 0 && <span className="block truncate text-[11px] text-subtle">{a.aliases.slice(0, 4).join(", ")}</span>}
                          </TableCell>
                          <TableCell className="text-xs">{ACTOR_KIND_LABEL[a.kind]}</TableCell>
                          <TableCell className="max-w-48"><Targets t={a.targets} /></TableCell>
                          <TableCell className="tabular text-right text-xs">{a.techniques || "—"}</TableCell>
                          <TableCell className="tabular text-right text-xs">{a.indicators || "—"}</TableCell>
                          <TableCell className="text-xs whitespace-nowrap">{a.last_seen ? formatRelative(a.last_seen) : <span className="text-subtle">unknown</span>}</TableCell>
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
          {selected ? <ActorPanel id={selected} onClose={() => setSelected(null)} onTechnique={(t) => reset(() => setTechnique(t))} />
            : <div className="rounded-lg border border-dashed bg-card px-5 py-8 text-center text-xs text-muted-foreground">Select an actor to see its techniques, targets and any sightings in your environment.</div>}
        </div>
      </div>
    </>
  )
}

function ActorPanel({ id, onClose, onTechnique }: { id: string; onClose: () => void; onTechnique: (t: string) => void }) {
  const { can } = useAuth()
  const q = useQuery({ queryKey: ["actors", id], queryFn: () => api<ActorDetail>(`/threat-intel/actors/${id}`) })
  if (q.isPending) return <Panel title="Loading…"><LoadingState /></Panel>
  if (q.isError) return <Panel title="Actor"><ErrorState error={q.error} /></Panel>
  const a = q.data
  const byTactic = new Map<string, ActorDetail["techniques"]>()
  for (const t of a.techniques) for (const tac of t.tactics.length ? t.tactics : ["other"]) byTactic.set(tac, [...(byTactic.get(tac) ?? []), t])
  const attrs = Object.entries(a.attrs).filter(([, v]) => v !== null && v !== "" && !(Array.isArray(v) && !v.length))
  return (
    <Panel title={a.name} description={`${ACTOR_KIND_LABEL[a.kind]} · ${a.source}`} actions={<Button size="icon-xs" variant="ghost" aria-label="Close" onClick={onClose}><X className="size-3.5" /></Button>}>
      <div className="max-h-[75vh] space-y-3 overflow-y-auto text-xs" data-testid="actor-panel">
        {a.aliases.length > 0 && <p><span className="text-subtle">Also known as </span>{a.aliases.join(", ")}</p>}
        <p className="flex flex-wrap gap-1">
          {a.tlp && <Badge variant="outline" className="uppercase">{a.tlp}</Badge>}
          {a.confidence != null && <Badge variant="outline">source confidence {a.confidence}</Badge>}
          <Badge variant="outline">first seen {a.first_seen ? formatDateTime(a.first_seen) : "unknown"}</Badge>
          <Badge variant="outline">last seen {a.last_seen ? formatDateTime(a.last_seen) : "unknown"}</Badge>
        </p>
        {a.description && <p className="whitespace-pre-line text-muted-foreground">{a.description}</p>}
        {attrs.length > 0 && (
          <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5">
            {attrs.map(([k, v]) => <><dt key={`${k}-t`} className="text-subtle">{k.replaceAll("_", " ")}</dt><dd key={`${k}-d`}>{Array.isArray(v) ? v.join(", ") : String(v)}</dd></>)}
          </dl>
        )}
        {a.sightings.length > 0 && (
          <div className="rounded-sm border border-sev-critical/30 bg-sev-critical/5 p-2">
            <p className="mb-1 font-medium text-sev-critical">Seen in your environment</p>
            <ul className="space-y-0.5">
              {a.sightings.map((s) => (
                <li key={`${s.entity.id}:${s.indicator.id}`}>
                  {can("attack_graph.read") ? <Link className="font-mono text-primary hover:underline" href={`/attack-graph?entity=${s.entity.id}&hours=168`}>{s.entity.value}</Link> : <span className="font-mono">{s.entity.value}</span>}
                  <span className="text-muted-foreground"> · {s.entity.alert_count} alerts · last {formatRelative(s.entity.last_seen)}</span>
                </li>
              ))}
            </ul>
            <p className="mt-1 text-[11px] text-subtle">An exact match of an indicator the source attributes to this actor; not proof that this actor was involved.</p>
          </div>
        )}
        <p className="text-muted-foreground">{a.indicators} indicator(s) attributed by the source.</p>
        {Object.entries(a.targets).length > 0 && (
          <div><p className="mb-0.5 font-medium">Targets</p>
            {Object.entries(a.targets).map(([k, v]) => <p key={k}><span className="text-subtle capitalize">{k}: </span>{v?.join(", ")}</p>)}</div>
        )}
        <div>
          <p className="mb-1 font-medium">ATT&amp;CK techniques ({a.techniques.length})</p>
          {a.techniques.length === 0 ? <p className="text-muted-foreground">None published by the source.</p> : (
            <div className="space-y-1.5">
              {[...byTactic.entries()].map(([tac, ts]) => (
                <div key={tac}><p className="text-[11px] text-subtle capitalize">{tac.replaceAll("-", " ")}</p>
                  <div className="flex flex-wrap gap-1">
                    {ts.map((t) => (
                      <button key={`${tac}-${t.id}`} type="button" onClick={() => onTechnique(t.id)} title={`${t.name ?? t.id}${t.observed_in_alerts ? ` · ${t.observed_in_alerts} alerts in 90 days` : ""}. Click: other actors using it.`}
                        className={cn("rounded-sm border px-1.5 py-0.5 font-mono text-[11px] hover:bg-muted", t.observed_in_alerts > 0 && "border-sev-info/40 bg-sev-info/10")}>
                        {t.id}{t.name && <span className="ml-1 font-sans text-muted-foreground">{t.name}</span>}
                      </button>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          )}
          {can("detection.read") && a.techniques.length > 0 && <Link className="mt-2 inline-block text-primary hover:underline" href="/detection?tab=coverage">Detection coverage for actors like this →</Link>}
        </div>
        {a.external_refs.length > 0 && (
          <div><p className="mb-0.5 font-medium">References</p>
            <ul className="space-y-0.5">{a.external_refs.map((r, i) => (
              <li key={i} className="truncate">{r.url ? <a className="text-primary hover:underline" href={safeHref(r.url)} target="_blank" rel="noreferrer noopener">{r.source}{r.id && ` ${r.id}`}</a> : <span>{r.source} {r.id}</span>}</li>
            ))}</ul></div>
        )}
      </div>
    </Panel>
  )
}
