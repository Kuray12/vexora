"use client"

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import Link from "next/link"
import { useParams, useRouter } from "next/navigation"
import { ArrowLeft, Pencil, Trash2 } from "lucide-react"
import { useState, type ReactNode } from "react"
import { toast } from "sonner"

import { ConfirmDialog } from "@/components/common/confirm-dialog"
import { AlertStatusBadge, SeverityBadge } from "@/components/soc-operations/alerts/severity-badge"
import { AssetDialog, CriticalityLabel } from "@/components/soc-operations/assets/asset-ui"
import { IncidentStatusBadge, PriorityBadge } from "@/components/soc-operations/incidents/incident-ui"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Panel } from "@/components/ui/panel"
import { ErrorState, LoadingState } from "@/components/ui/states"
import { api } from "@/lib/api"
import { sourceLabel, type AssetDetail } from "@/lib/assets"
import { useAuth } from "@/lib/auth"
import { formatDateTime, formatRelative } from "@/lib/format"
import { toastError } from "@/lib/hooks"
import type { Incident, IncidentStatus } from "@/lib/incidents"

const SEVS = ["critical", "high", "medium", "low", "informational"]

export function AssetDetailView() {
  const { id } = useParams<{ id: string }>()
  const router = useRouter()
  const { can } = useAuth()
  const qc = useQueryClient()
  const [editing, setEditing] = useState(false)
  const [deleting, setDeleting] = useState(false)
  const q = useQuery({ queryKey: ["assets", id], queryFn: () => api<AssetDetail>(`/assets/${id}`) })
  const del = useMutation({
    mutationFn: () => api(`/assets/${id}`, { method: "DELETE" }),
    onSuccess: () => { void qc.invalidateQueries({ queryKey: ["assets"] }); toast.success("Asset deleted"); router.push("/assets") },
    onError: (e) => toastError(e),
  })
  if (q.isError) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />
  if (q.isPending) return <LoadingState />
  const a = q.data
  const manage = can("assets.manage")
  const total30 = Object.values(a.alerts_by_severity_30d).reduce((x, y) => x + y, 0)
  return (
    <>
      <Link href="/assets" className="mb-3 inline-flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground"><ArrowLeft className="size-3.5" /> Assets</Link>
      <header className="mb-5 flex flex-col gap-3 rounded-lg border bg-card p-4 sm:flex-row sm:items-start sm:justify-between" data-testid="asset-header">
        <div className="min-w-0">
          <h1 className="truncate font-mono text-xl font-semibold">{a.hostname}</h1>
          <div className="mt-1.5 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted-foreground">
            <CriticalityLabel value={a.criticality} />
            {a.environment && <span>{a.environment}</span>}
            {a.owner && <span>Owner: <span className="text-foreground">{a.owner}</span></span>}
            {a.business_unit && <span>{a.business_unit}</span>}
            <span title={formatDateTime(a.last_seen_at)}>Last seen {a.last_seen_at ? formatRelative(a.last_seen_at) : "never"}</span>
          </div>
          {a.criticality_points !== 0 && (
            <p className="mt-2 text-xs text-muted-foreground">
              Scoring: alerts on this host get {a.criticality_points > 0 ? "+" : ""}{a.criticality_points} pre-score points{a.criticality === "critical" ? "; new incidents with its alerts start one priority level higher" : ""}.
            </p>
          )}
        </div>
        {manage && (
          <div className="flex shrink-0 gap-2">
            <Button variant="outline" size="sm" onClick={() => setEditing(true)}><Pencil className="size-3.5" /> Edit</Button>
            <Button variant="outline" size="sm" onClick={() => setDeleting(true)}><Trash2 className="size-3.5" /> Delete</Button>
          </div>
        )}
      </header>

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_340px]">
        <div className="flex min-w-0 flex-col gap-5">
          <Panel title="Recent alerts" description={`${total30} in the last 30 days`} bodyClassName="p-0">
            <div className="flex gap-4 border-b px-4 py-2.5 text-xs">
              {SEVS.filter((s) => a.alerts_by_severity_30d[s]).map((s) => (
                <span key={s} className="inline-flex items-center gap-1.5"><SeverityBadge severity={s} /><span className="tabular font-medium">{a.alerts_by_severity_30d[s]}</span></span>
              ))}
              {total30 === 0 && <span className="text-muted-foreground">No alerts in the last 30 days.</span>}
            </div>
            {a.recent_alerts.length === 0 ? <p className="px-4 py-3 text-xs text-muted-foreground">No alerts name this host.</p> : (
              <ul className="divide-y">
                {a.recent_alerts.map((x) => (
                  <li key={x.id} className="flex items-center gap-3 px-4 py-2 text-sm">
                    <SeverityBadge severity={x.severity} />
                    <Link href={`/alerts/${x.id}`} className="min-w-0 flex-1 truncate hover:underline">{x.title}</Link>
                    <AlertStatusBadge status={x.status} />
                    <span className="w-20 shrink-0 text-right text-xs text-muted-foreground" title={formatDateTime(x.event_time)}>{formatRelative(x.event_time)}</span>
                  </li>
                ))}
              </ul>
            )}
          </Panel>
          <Panel title="Cases" bodyClassName="p-0">
            <History empty="No case includes alerts on this host." rows={a.cases.map((c) => ({
              id: c.id, href: `/investigations/${c.id}`, ref: c.ref, title: c.title, when: c.created_at,
              right: <><SeverityBadge severity={c.severity} /><Badge variant="outline">{c.verdict?.replace("_", " ") ?? c.status.replace("_", " ")}</Badge></>,
            }))} />
          </Panel>
          <Panel title="Incidents" bodyClassName="p-0">
            <History empty="No incident is linked to alerts on this host." rows={a.incidents.map((c) => ({
              id: c.id, href: `/incidents/${c.id}`, ref: c.ref, title: c.title, when: c.created_at,
              right: <><PriorityBadge priority={c.priority as Incident["priority"]} /><IncidentStatusBadge status={c.status as IncidentStatus} /></>,
            }))} />
          </Panel>
          <Panel title="Response actions" bodyClassName="p-0">
            <History empty="No response action targeted this host." rows={a.responses.map((r) => ({
              id: r.id, href: "/automation/actions", ref: r.capability, title: r.target, when: r.created_at,
              right: <Badge variant="outline">{r.status}</Badge>,
            }))} />
          </Panel>
        </div>
        <aside className="flex flex-col gap-5">
          <Panel title="Details" bodyClassName="px-4 py-1">
            <dl className="divide-y text-sm">
              <Row label="IP addresses">{a.ips.length ? <span className="font-mono text-xs">{a.ips.join(", ")}</span> : "—"}</Row>
              <Row label="Operating system">{a.os ?? "—"}</Row>
              <Row label="Location">{a.location ?? "—"}</Row>
              <Row label="Tags">{a.tags.length ? <span className="flex flex-wrap justify-end gap-1">{a.tags.map((t) => <Badge key={t} variant="outline">{t}</Badge>)}</span> : "—"}</Row>
              <Row label="First seen">{formatDateTime(a.first_seen_at)}</Row>
              <Row label="Updated">{formatDateTime(a.updated_at)}</Row>
            </dl>
          </Panel>
          {a.notes && <Panel title="Notes"><p className="text-sm whitespace-pre-wrap">{a.notes}</p></Panel>}
          <Panel title="Sources" description="Where this host was seen">
            <ul className="flex flex-col gap-1.5 text-sm">
              {Object.entries(a.sources).map(([k, t]) => (
                <li key={k} className="flex justify-between gap-3"><span>{sourceLabel(k)}</span><span className="text-xs text-muted-foreground" title={formatDateTime(t)}>{formatRelative(t)}</span></li>
              ))}
            </ul>
          </Panel>
        </aside>
      </div>
      {editing && <AssetDialog asset={a} onClose={() => setEditing(false)} />}
      <ConfirmDialog open={deleting} onOpenChange={setDeleting} title={`Delete ${a.hostname}?`}
        description="Removes the asset and its business context. Alerts, cases and incidents are kept. If the host is still reporting, discovery adds it again without criticality or owner."
        confirmLabel="Delete asset" destructive onConfirm={async () => { await del.mutateAsync() }} />
    </>
  )
}

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex items-start justify-between gap-3 py-2">
      <dt className="text-xs text-muted-foreground">{label}</dt>
      <dd className="min-w-0 text-right">{children}</dd>
    </div>
  )
}

function History({ rows, empty }: { rows: { id: string; href: string; ref: string; title: string; when: string; right: ReactNode }[]; empty: string }) {
  if (!rows.length) return <p className="px-4 py-3 text-xs text-muted-foreground">{empty}</p>
  return (
    <ul className="divide-y">
      {rows.map((r) => (
        <li key={r.id} className="flex items-center gap-3 px-4 py-2 text-sm">
          <span className="w-24 shrink-0 font-mono text-xs text-muted-foreground">{r.ref}</span>
          <Link href={r.href} className="min-w-0 flex-1 truncate hover:underline">{r.title}</Link>
          <span className="flex shrink-0 items-center gap-1.5">{r.right}</span>
          <span className="w-20 shrink-0 text-right text-xs text-muted-foreground" title={formatDateTime(r.when)}>{formatRelative(r.when)}</span>
        </li>
      ))}
    </ul>
  )
}
