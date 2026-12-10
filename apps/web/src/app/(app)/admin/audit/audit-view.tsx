"use client"

import { keepPreviousData, useMutation, useQuery } from "@tanstack/react-query"
import { Loader2, Search, ShieldCheck, X } from "lucide-react"
import { useSearchParams } from "next/navigation"
import { useState } from "react"

import { actionLabel, AUDIT_CATEGORIES, OutcomeBadge } from "@/components/admin/audit/audit-labels"
import { Pagination } from "@/components/common/pagination"
import { PageHeader } from "@/components/layout/page-header"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet"
import { EmptyState, ErrorState, LoadingState } from "@/components/ui/states"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { api } from "@/lib/api"
import { formatDateTime } from "@/lib/format"
import { toastError, useDebounced } from "@/lib/hooks"
import type { AuditEntry, ChainVerification, Page } from "@/lib/types"

const PAGE_SIZE = 50

/** datetime-local value (viewer's local time) → ISO UTC string. */
function toIso(local: string): string | undefined {
  if (!local) return undefined
  const d = new Date(local)
  return Number.isNaN(d.getTime()) ? undefined : d.toISOString()
}

export function AuditView() {
  const [q, setQ] = useState("")
  const [category, setCategory] = useState("all")
  const [outcome, setOutcome] = useState("all")
  const [since, setSince] = useState("")
  const [until, setUntil] = useState("")
  const params = useSearchParams()
  const [resourceId, setResourceId] = useState<string | null>(() => params.get("resource_id"))
  const [page, setPage] = useState(1)
  const [selected, setSelected] = useState<AuditEntry | null>(null)
  const search = useDebounced(q)
  const logs = useQuery({
    queryKey: ["audit", { search, category, outcome, since, until, resourceId, page }],
    queryFn: () =>
      api<Page<AuditEntry>>("/audit/logs", {
        query: {
          q: search,
          category: category === "all" ? undefined : category,
          outcome: outcome === "all" ? undefined : outcome,
          since: toIso(since),
          until: toIso(until),
          resource_id: resourceId ?? undefined,
          page,
          page_size: PAGE_SIZE,
        },
      }),
    placeholderData: keepPreviousData,
  })

  const reset = (fn: () => void) => { fn(); setPage(1) }
  const verify = useMutation({ mutationFn: () => api<ChainVerification>("/audit/chain"), onError: (e) => toastError(e) })

  return (
    <>
      <PageHeader
        title="Audit Logs"
        description="Append-only record of authentication, authorization and administrative activity. Entries cannot be modified or deleted, including at the database level, and are hash-chained so tampering is detectable."
        actions={<Button variant="outline" onClick={() => verify.mutate()} disabled={verify.isPending}>{verify.isPending ? <Loader2 className="size-4 animate-spin" /> : <ShieldCheck className="size-4" />} Verify integrity</Button>}
      />
      {verify.data && (
        <div data-testid="chain-result" className={verify.data.ok
          ? "mb-4 rounded-md border border-sev-low/30 bg-sev-low/10 px-3 py-2 text-xs"
          : "mb-4 rounded-md border border-sev-critical/30 bg-sev-critical/10 px-3 py-2 text-xs"}>
          <p className="font-medium">{verify.data.ok ? `Chain intact: ${verify.data.entries.toLocaleString()} entries verified` : "Chain verification FAILED"}</p>
          {verify.data.problems.map((p) => <p key={p} className="text-sev-critical">{p}</p>)}
          <p className="mt-1 text-muted-foreground">Starts from the {verify.data.starts_from}. Head #{verify.data.last_seq} · <span className="font-mono break-all">{verify.data.head_hash}</span></p>
          <p className="text-subtle">Record this head hash outside VEXORA (ticket, SIEM) from time to time: a later verification must still extend it.</p>
        </div>
      )}
      <div className="rounded-lg border bg-card">
        <div className="grid gap-2 border-b p-3 sm:grid-cols-2 xl:grid-cols-[minmax(0,1fr)_180px_150px_200px_200px]">
          <div className="relative">
            <Search className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-subtle" aria-hidden />
            <Input aria-label="Search audit log" placeholder="Search actor, action, resource" className="pl-8"
              value={q} onChange={(e) => reset(() => setQ(e.target.value))} />
          </div>
          <Select value={category} onValueChange={(v) => reset(() => setCategory(v))}>
            <SelectTrigger aria-label="Category"><SelectValue /></SelectTrigger>
            <SelectContent>
              <SelectItem value="all">All categories</SelectItem>
              {AUDIT_CATEGORIES.map((c) => <SelectItem key={c} value={c}>{c.replace("_", " ")}</SelectItem>)}
            </SelectContent>
          </Select>
          <Select value={outcome} onValueChange={(v) => reset(() => setOutcome(v))}>
            <SelectTrigger aria-label="Outcome"><SelectValue /></SelectTrigger>
            <SelectContent>
              <SelectItem value="all">All outcomes</SelectItem>
              <SelectItem value="success">Success</SelectItem>
              <SelectItem value="failure">Failure</SelectItem>
              <SelectItem value="denied">Denied</SelectItem>
            </SelectContent>
          </Select>
          <div className="flex items-center gap-1.5">
            <Label htmlFor="since" className="w-10 shrink-0 text-xs text-muted-foreground">From</Label>
            <Input id="since" type="datetime-local" value={since} onChange={(e) => reset(() => setSince(e.target.value))} />
          </div>
          <div className="flex items-center gap-1.5">
            <Label htmlFor="until" className="w-10 shrink-0 text-xs text-muted-foreground">To</Label>
            <Input id="until" type="datetime-local" value={until} onChange={(e) => reset(() => setUntil(e.target.value))} />
          </div>
        </div>
        {resourceId && (
          <div className="flex items-center gap-2 border-b px-3 py-2 text-xs">
            <span className="text-muted-foreground">Resource</span>
            <Badge variant="outline" className="font-mono">{resourceId}</Badge>
            <Button variant="ghost" size="icon-xs" aria-label="Clear resource filter" onClick={() => reset(() => setResourceId(null))}>
              <X className="size-3" />
            </Button>
          </div>
        )}

        {logs.isPending ? <LoadingState /> : logs.isError ? <ErrorState error={logs.error} onRetry={() => void logs.refetch()} /> :
          logs.data.items.length === 0 ? <EmptyState title="No audit entries match these filters" /> : (
            <>
              <div className="overflow-x-auto">
                <Table>
                  <TableHeader>
                    <TableRow>
                    <TableHead className="w-48">Time</TableHead>
                    <TableHead>Event</TableHead>
                    <TableHead>Outcome</TableHead>
                    <TableHead>Actor</TableHead>
                    <TableHead className="hidden lg:table-cell">Source IP</TableHead>
                    <TableHead className="hidden xl:table-cell">Resource</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {logs.data.items.map((a) => (
                      <TableRow key={a.id} className="cursor-pointer" onClick={() => setSelected(a)}>
                        <TableCell className="font-mono text-[11px] whitespace-nowrap text-muted-foreground">{formatDateTime(a.occurred_at)}</TableCell>
                        <TableCell>
                          <span className="font-medium">{actionLabel(a.action)}</span>
                          <span className="ml-2 font-mono text-[11px] text-subtle">{a.action}</span>
                        </TableCell>
                        <TableCell><OutcomeBadge outcome={a.outcome} /></TableCell>
                        <TableCell className="max-w-56 truncate">{a.actor_label ?? <span className="text-subtle">system</span>}</TableCell>
                        <TableCell className="hidden font-mono text-[11px] lg:table-cell">{a.actor_ip ?? "—"}</TableCell>
                        <TableCell className="hidden max-w-56 truncate font-mono text-[11px] text-muted-foreground xl:table-cell">
                          {a.resource_type ? `${a.resource_type}:${a.resource_id ?? ""}` : "—"}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
              <Pagination page={page} pageSize={PAGE_SIZE} total={logs.data.total} onPage={setPage} />
            </>
          )}
      </div>

      <Sheet open={selected !== null} onOpenChange={(o) => !o && setSelected(null)}>
        <SheetContent className="w-full gap-0 sm:max-w-lg">
          {selected && (
            <>
              <SheetHeader className="border-b">
                <SheetTitle>{actionLabel(selected.action)}</SheetTitle>
                <SheetDescription className="font-mono text-xs">{selected.id}</SheetDescription>
              </SheetHeader>
              <div className="flex flex-col gap-4 overflow-y-auto p-4 text-[13px]">
                <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5">
                  {([
                    ["Time", formatDateTime(selected.occurred_at)],
                    ["Time (UTC)", selected.occurred_at],
                    ["Category", selected.category],
                    ["Action", selected.action],
                    ["Outcome", selected.outcome],
                    ["Actor", selected.actor_label ?? "system"],
                    ["Actor ID", selected.actor_user_id ?? "—"],
                    ["Source IP", selected.actor_ip ?? "—"],
                    ["User agent", selected.user_agent ?? "—"],
                    ["Resource", selected.resource_type ? `${selected.resource_type}:${selected.resource_id ?? ""}` : "—"],
                    ["Request ID", selected.request_id ?? "—"],
                  ] as const).map(([k, v]) => (
                    <div key={k} className="contents">
                      <dt className="text-muted-foreground">{k}</dt>
                      <dd className="min-w-0 font-mono text-[12px] break-all">{v}</dd>
                    </div>
                  ))}
                </dl>
                <div>
                  <p className="mb-1.5 text-xs font-medium text-muted-foreground">Details</p>
                  <pre className="overflow-x-auto rounded-md border bg-muted p-3 font-mono text-[11px] leading-relaxed">
                    {JSON.stringify(selected.details, null, 2)}
                  </pre>
                </div>
              </div>
            </>
          )}
        </SheetContent>
      </Sheet>
    </>
  )
}
