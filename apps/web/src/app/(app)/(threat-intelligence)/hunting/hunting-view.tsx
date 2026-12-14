"use client"

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { ChevronDown, Loader2, Play, Save, Trash2 } from "lucide-react"
import { Fragment, useState } from "react"
import { toast } from "sonner"

import { FormError } from "@/components/auth/form-bits"
import { PageHeader } from "@/components/layout/page-header"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Panel } from "@/components/ui/panel"
import { EmptyState, ErrorState, LoadingState } from "@/components/ui/states"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { Textarea } from "@/components/ui/textarea"
import { api, errorLines } from "@/lib/api"
import { formatDateTime, formatRelative } from "@/lib/format"
import { toastError } from "@/lib/hooks"
import type { HuntConnector, HuntRow, HuntRun } from "@/lib/intel"
import type { Page } from "@/lib/types"
import { cn } from "@/lib/utils"

const WINDOWS = [1, 6, 24, 72, 168, 720]
interface Saved { id: string; name: string; description: string | null; connector_id: string; query: string; index: string | null; hours: number }

export function HuntingView() {
  const qc = useQueryClient()
  const conns = useQuery({ queryKey: ["hunting", "connectors"], queryFn: () => api<HuntConnector[]>("/hunting/connectors") })
  const saved = useQuery({ queryKey: ["hunting", "saved"], queryFn: () => api<Saved[]>("/hunting/saved") })
  const runs = useQuery({ queryKey: ["hunting", "runs"], queryFn: () => api<Page<HuntRun>>("/hunting/runs", { query: { page_size: 15 } }) })
  const [connector, setConnector] = useState<string>("")
  const [query, setQuery] = useState("")
  const [hours, setHours] = useState(24)
  const [limit, setLimit] = useState(100)
  const [index, setIndex] = useState("")
  const [result, setResult] = useState<HuntRun | null>(null)
  const [errors, setErrors] = useState<string[] | null>(null)
  const [open, setOpen] = useState<number | null>(null)
  const supported = conns.data?.filter((c) => c.supported) ?? []
  const current = conns.data?.find((c) => c.id === connector) ?? supported[0]
  const run = useMutation({
    mutationFn: () => api<HuntRun>("/hunting/run", { method: "POST", body: { connector_id: current!.id, query, hours, limit, index: index.trim() || null } }),
    onMutate: () => { setErrors(null); setOpen(null) },
    onSuccess: (r) => { setResult(r); void qc.invalidateQueries({ queryKey: ["hunting", "runs"] }); if (r.status === "failed") toast.error("Query failed") },
    onError: (e) => setErrors(errorLines(e)),
  })
  const save = useMutation({
    mutationFn: (name: string) => api("/hunting/saved", { method: "POST", body: { name, connector_id: current!.id, query, hours, index: index.trim() || null } }),
    onSuccess: () => { void qc.invalidateQueries({ queryKey: ["hunting", "saved"] }); toast.success("Hunt saved") },
    onError: (e) => toastError(e),
  })
  const del = useMutation({
    mutationFn: (id: string) => api(`/hunting/saved/${id}`, { method: "DELETE" }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["hunting", "saved"] }),
    onError: (e) => toastError(e),
  })
  function load(s: Saved) { setConnector(s.connector_id); setQuery(s.query); setHours(s.hours); setIndex(s.index ?? ""); setResult(null) }

  return (
    <>
      <PageHeader title="Threat Hunting"
        description="Run read-only queries against a connected SIEM. Every query is recorded with its results and audited. Supported: Wazuh and Elastic (Lucene query string), Microsoft Sentinel (KQL), Splunk (SPL search terms and reporting commands only: no outputlookup, collect, sendemail, subsearches or macros) and QRadar (one AQL SELECT). VEXORA always sets the index and time window." />
      {conns.isPending ? <LoadingState /> : conns.isError ? <ErrorState error={conns.error} /> : supported.length === 0 ? (
        <div className="rounded-lg border bg-card"><EmptyState title="No huntable connector">Connect and validate a Wazuh, Elastic or Microsoft Sentinel connector first.</EmptyState></div>
      ) : (
        <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_340px]">
          <div className="flex min-w-0 flex-col gap-4">
            <Panel title="Query">
              <form className="flex flex-col gap-3" onSubmit={(e) => { e.preventDefault(); if (query.trim()) run.mutate() }}>
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <label className="flex items-center gap-1">Connector
                    <select aria-label="Connector" className="h-8 rounded-md border bg-background px-2" value={current?.id ?? ""} onChange={(e) => setConnector(e.target.value)}>
                      {supported.map((c) => <option key={c.id} value={c.id}>{c.name}{c.validated ? "" : " (not validated)"}</option>)}
                    </select>
                  </label>
                  <Badge variant="outline" className="uppercase">{current?.language}</Badge>
                  <span className="text-subtle">Window</span>
                  <div className="flex gap-1" role="group" aria-label="Time window">
                    {WINDOWS.map((h) => <button key={h} type="button" aria-pressed={hours === h} onClick={() => setHours(h)}
                      className={cn("rounded-md px-2 py-1", hours === h ? "bg-primary text-primary-foreground" : "text-muted-foreground hover:bg-muted")}>{h < 24 ? `${h}h` : `${h / 24}d`}</button>)}
                  </div>
                  <label className="flex items-center gap-1">Limit<Input aria-label="Result limit" type="number" min={1} max={500} className="h-8 w-20 text-xs" value={limit} onChange={(e) => setLimit(Number(e.target.value) || 100)} /></label>
                  {(current?.language === "lucene" || current?.language === "spl") && <Input aria-label="Index pattern" placeholder={current.default_index ?? "index"} className="h-8 w-56 font-mono text-xs" value={index} onChange={(e) => setIndex(e.target.value)} />}
                </div>
                <Textarea aria-label="Hunt query" rows={4} className="font-mono text-xs" placeholder={current?.hint ?? ""} value={query} onChange={(e) => setQuery(e.target.value)} />
                <FormError lines={errors} />
                <div className="flex gap-2">
                  <Button type="submit" disabled={!query.trim() || run.isPending || !current?.validated}>{run.isPending ? <Loader2 className="size-4 animate-spin" /> : <Play className="size-4" />} Run hunt</Button>
                  <Button type="button" variant="outline" disabled={!query.trim() || save.isPending} onClick={() => { const n = window.prompt("Name this hunt"); if (n && n.trim().length >= 3) save.mutate(n.trim()) }}><Save className="size-4" /> Save</Button>
                  {!current?.validated && <span className="self-center text-xs text-sev-medium">Run a successful connection test on this connector first.</span>}
                </div>
              </form>
            </Panel>
            {result && (
              <Panel title={result.status === "failed" ? "Query failed" : `${result.result_count} result(s)${result.truncated ? " (limit reached)" : ""}`}
                description={`${result.connector_name} · ${formatDateTime(result.window_start)} → ${formatDateTime(result.window_end)}${result.duration_ms != null ? ` · ${result.duration_ms} ms` : ""}`} bodyClassName="p-0">
                {result.error ? <p className="px-4 py-3 text-sm text-sev-critical">{result.error}</p> : (result.rows ?? []).length === 0 ? <EmptyState title="No matches in this window" /> : (
                  <div className="overflow-x-auto" data-testid="hunt-results">
                    <Table>
                      <TableHeader><TableRow><TableHead className="w-6" /><TableHead>Time</TableHead><TableHead>Title</TableHead><TableHead>Host</TableHead><TableHead>Summary</TableHead></TableRow></TableHeader>
                      <TableBody>
                        {(result.rows ?? []).map((r: HuntRow, i) => (
                          <Fragment key={i}>
                            <TableRow className="cursor-pointer" onClick={() => setOpen(open === i ? null : i)}>
                              <TableCell><ChevronDown className={cn("size-3.5 transition-transform", open === i && "rotate-180")} /></TableCell>
                              <TableCell className="font-mono text-[11px] whitespace-nowrap">{r.time ?? "—"}</TableCell>
                              <TableCell className="max-w-sm text-xs">{r.title ?? "—"}{r.rule_id && <span className="ml-1 font-mono text-subtle">({r.rule_id})</span>}</TableCell>
                              <TableCell className="font-mono text-xs">{r.host ?? "—"}</TableCell>
                              <TableCell className="max-w-md truncate text-xs text-muted-foreground">{r.summary ?? ""}</TableCell>
                            </TableRow>
                            {open === i && (
                              <TableRow><TableCell colSpan={5}><pre className="max-h-80 overflow-auto rounded-sm border bg-muted p-2 font-mono text-[11px]">{JSON.stringify(r.doc, null, 2)}</pre>
                                {r.ref && <p className="mt-1 font-mono text-[11px] text-subtle">source ref: {r.ref}</p>}</TableCell></TableRow>
                            )}
                          </Fragment>
                        ))}
                      </TableBody>
                    </Table>
                  </div>
                )}
              </Panel>
            )}
          </div>
          <div className="flex flex-col gap-4">
            <Panel title="Saved hunts">
              {saved.data?.length === 0 ? <p className="text-xs text-muted-foreground">None yet.</p> : (
                <ul className="space-y-1.5">
                  {saved.data?.map((s) => (
                    <li key={s.id} className="flex items-start gap-2 text-xs">
                      <button type="button" className="min-w-0 flex-1 text-left hover:underline" onClick={() => load(s)}>
                        <span className="font-medium">{s.name}</span><span className="block truncate font-mono text-[11px] text-subtle">{s.query}</span>
                      </button>
                      <Button size="icon-xs" variant="ghost" aria-label={`Delete ${s.name}`} onClick={() => del.mutate(s.id)}><Trash2 className="size-3" /></Button>
                    </li>
                  ))}
                </ul>
              )}
            </Panel>
            <Panel title="Recent runs" description="Recorded for every user with hunting rights">
              <ul className="space-y-1.5 text-xs">
                {runs.data?.items.map((r) => (
                  <li key={r.id}>
                    <button type="button" className="w-full text-left hover:underline" onClick={async () => { setResult(await api<HuntRun>(`/hunting/runs/${r.id}`)) }}>
                      <span className="flex items-center gap-1.5">{r.status === "succeeded" ? <Badge variant="success">{r.result_count}</Badge> : <Badge variant="critical">failed</Badge>}<span className="text-subtle">{formatRelative(r.created_at)} · {r.connector_name}</span></span>
                      <span className="block truncate font-mono text-[11px]">{r.query}</span>
                    </button>
                  </li>
                ))}
              </ul>
            </Panel>
          </div>
        </div>
      )}
    </>
  )
}
