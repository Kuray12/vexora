"use client"

import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Check, CircleDashed, Download, FileText, Loader2, Lock } from "lucide-react"
import { useMemo, useState, type FormEvent } from "react"
import { toast } from "sonner"

import { Field, FormError } from "@/components/auth/form-bits"
import { Pagination } from "@/components/common/pagination"
import { PageHeader } from "@/components/layout/page-header"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Input } from "@/components/ui/input"
import { Panel } from "@/components/ui/panel"
import { EmptyState, ErrorState, LoadingState } from "@/components/ui/states"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { api, errorLines } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import { formatDateTime } from "@/lib/format"
import type { Page } from "@/lib/types"
import { cn } from "@/lib/utils"

interface ReportType {
  key: string
  label: string
  description: string
  contents: string[]
  allowed: boolean
  missing_permissions: string[]
  sections: { key: string; title: string; state: "included" | "not_available" | "insufficient_permission"; note: string }[] | null
}

interface Report {
  id: string
  report_type: string
  type_label: string
  title: string
  period_start: string
  period_end: string
  timezone: string
  parameters: { start?: string; end?: string; categories?: string[] }
  file_size: number
  page_count: number
  sha256: string
  generation_ms: number
  generated_by_label: string
  created_at: string
}

const CATEGORIES = ["authentication", "authorization", "user_management", "role_management",
  "configuration", "orchestration", "operations", "reporting"]
const TZ_SUGGESTIONS = ["UTC", "Asia/Jakarta", "Asia/Makassar", "Asia/Jayapura", "Asia/Singapore"]
const MAX_DAYS = 366

// --- plain-date helpers (YYYY-MM-DD, timezone-independent arithmetic) -------
function todayIn(tz: string): string {
  try {
    return new Intl.DateTimeFormat("en-CA", { timeZone: tz }).format(new Date())
  } catch {
    return new Date().toISOString().slice(0, 10)
  }
}
function addDays(d: string, n: number): string {
  const [y, m, day] = d.split("-").map(Number)
  return new Date(Date.UTC(y!, m! - 1, day! + n)).toISOString().slice(0, 10)
}
function daysBetween(a: string, b: string): number {
  return Math.round((Date.parse(`${b}T00:00:00Z`) - Date.parse(`${a}T00:00:00Z`)) / 86_400_000)
}
function fmtDate(d: string): string {
  return new Date(`${d}T00:00:00Z`).toLocaleDateString(undefined, { day: "2-digit", month: "short", year: "numeric", timeZone: "UTC" })
}

type Preset = "today" | "7d" | "30d" | "month" | "last_month" | "custom"
function presetRange(p: Preset, tz: string): [string, string] | null {
  const t = todayIn(tz)
  const [y, m] = t.split("-").map(Number)
  switch (p) {
    case "today": return [t, t]
    case "7d": return [addDays(t, -6), t]
    case "30d": return [addDays(t, -29), t]
    case "month": return [`${t.slice(0, 8)}01`, t]
    case "last_month": {
      const first = new Date(Date.UTC(y!, m! - 2, 1)).toISOString().slice(0, 10)
      const last = new Date(Date.UTC(y!, m! - 1, 0)).toISOString().slice(0, 10)
      return [first, last]
    }
    default: return null
  }
}
const PRESETS: [Preset, string][] = [
  ["today", "Today"], ["7d", "Last 7 days"], ["30d", "Last 30 days"],
  ["month", "This month"], ["last_month", "Last month"], ["custom", "Custom"],
]

function size(bytes: number): string {
  return bytes < 1024 * 1024 ? `${Math.round(bytes / 1024)} KB` : `${(bytes / 1024 / 1024).toFixed(1)} MB`
}

function download(id: string) {
  const a = document.createElement("a")
  a.href = `/api/v1/reports/${id}/download`
  a.rel = "noopener"
  document.body.appendChild(a)
  a.click()
  a.remove()
}

export function ReportsView() {
  const { can } = useAuth()
  return (
    <>
      <PageHeader
        title="Reports"
        description="Generate evidence-based PDF reports for any period. Every figure is computed from records in this installation; each report states what data it does and does not cover."
      />
      <div className="flex flex-col gap-5">
        {can("reports.generate") && <GeneratePanel />}
        <HistoryPanel />
      </div>
    </>
  )
}

function GeneratePanel() {
  const qc = useQueryClient()
  const types = useQuery({ queryKey: ["reports", "types"], queryFn: () => api<ReportType[]>("/reports/types") })
  const [type, setType] = useState<string | null>(null)
  const [tz, setTz] = useState(() => Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC")
  const [preset, setPreset] = useState<Preset>("7d")
  const initial = presetRange("7d", tz)!
  const [start, setStart] = useState(initial[0])
  const [end, setEnd] = useState(initial[1])
  const [title, setTitle] = useState("")
  const [categories, setCategories] = useState<string[]>([])
  const [errors, setErrors] = useState<string[] | null>(null)

  const selected = useMemo(
    () => types.data?.find((t) => t.key === (type ?? types.data.find((x) => x.allowed)?.key)),
    [types.data, type],
  )
  const today = todayIn(tz)
  const span = daysBetween(start, end) + 1
  const clientError =
    !start || !end ? "Select a start and end date."
      : end < start ? "The end date is before the start date."
        : end > today ? "The end date cannot be in the future."
          : span > MAX_DAYS ? `The period may cover at most ${MAX_DAYS} days.` : null

  const generate = useMutation({
    mutationFn: () => api<Report>("/reports", {
      method: "POST",
      body: {
        report_type: selected!.key, start_date: start, end_date: end, timezone: tz,
        title: title.trim() || undefined,
        categories: selected!.key === "audit_trail" && categories.length ? categories : undefined,
      },
    }),
    onSuccess: (r) => {
      void qc.invalidateQueries({ queryKey: ["reports", "list"] })
      toast.success(`${r.title} generated (${r.page_count} pages)`)
      download(r.id)
    },
    onError: (e) => setErrors(errorLines(e)),
  })

  function applyPreset(p: Preset) {
    setPreset(p)
    const r = presetRange(p, tz)
    if (r) { setStart(r[0]); setEnd(r[1]) }
  }

  function submit(e: FormEvent) {
    e.preventDefault()
    setErrors(null)
    if (clientError) { setErrors([clientError]); return }
    generate.mutate()
  }

  if (types.isPending) return <Panel title="Generate report"><LoadingState /></Panel>
  if (types.isError) return <Panel title="Generate report"><ErrorState error={types.error} /></Panel>

  return (
    <Panel title="Generate report" description="PDF with cover, executive summary, data coverage, charts and detail tables">
      <form onSubmit={submit} className="flex flex-col gap-5">
        <fieldset>
          <legend className="mb-2 text-xs font-medium text-muted-foreground">Report type</legend>
          <div className="grid gap-3 md:grid-cols-3" role="radiogroup">
            {types.data.map((t) => {
              const active = selected?.key === t.key
              return (
                <button key={t.key} type="button" role="radio" aria-checked={active} disabled={!t.allowed}
                  onClick={() => setType(t.key)}
                  className={cn(
                    "flex flex-col gap-2 rounded-md border p-3 text-left transition-colors",
                    active ? "border-primary bg-primary/5 ring-1 ring-primary" : "hover:border-border-strong",
                    !t.allowed && "cursor-not-allowed opacity-60",
                  )}>
                  <span className="flex items-center gap-2 text-[13px] font-medium">
                    <FileText className="size-4 text-muted-foreground" /> {t.label}
                    {active && <Check className="ml-auto size-4 text-primary" />}
                    {!t.allowed && <Lock className="ml-auto size-3.5 text-subtle" />}
                  </span>
                  <span className="text-xs text-muted-foreground">{t.description}</span>
                  {t.sections ? (
                    <ul className="space-y-0.5 text-[11px]" aria-label={`${t.label} sections`}>
                      {t.sections.map((s) => (
                        <li key={s.key} className="flex items-center gap-1.5" title={s.note}>
                          {s.state === "included"
                            ? <Check className="size-3 shrink-0 text-sev-low" />
                            : <CircleDashed className="size-3 shrink-0 text-subtle" />}
                          <span className={s.state === "included" ? "text-foreground" : "text-subtle"}>{s.title}</span>
                          {s.state === "not_available" && <span className="ml-auto text-[10px] text-subtle">not yet available</span>}
                          {s.state === "insufficient_permission" && <span className="ml-auto text-[10px] text-subtle">no access</span>}
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <ul className="space-y-0.5 text-[11px] text-subtle">
                      {t.contents.map((c) => <li key={c} className="before:mr-1 before:content-['–']">{c}</li>)}
                    </ul>
                  )}
                  {!t.allowed && <span className="text-[11px] text-sev-medium">Requires: {t.missing_permissions.join(", ")}</span>}
                </button>
              )
            })}
          </div>
        </fieldset>

        <fieldset className="flex flex-col gap-3">
          <legend className="mb-2 text-xs font-medium text-muted-foreground">Reporting period</legend>
          <div className="flex flex-wrap gap-1.5">
            {PRESETS.map(([p, label]) => (
              <Button key={p} type="button" size="sm" variant={preset === p ? "default" : "outline"} onClick={() => applyPreset(p)}>
                {label}
              </Button>
            ))}
          </div>
          <div className="grid gap-3 sm:grid-cols-3">
            <Field id="rp-start" label="Start date">
              <Input id="rp-start" type="date" required max={today} value={start}
                onChange={(e) => { setStart(e.target.value); setPreset("custom") }} />
            </Field>
            <Field id="rp-end" label="End date (inclusive)">
              <Input id="rp-end" type="date" required max={today} value={end}
                onChange={(e) => { setEnd(e.target.value); setPreset("custom") }} />
            </Field>
            <Field id="rp-tz" label="Timezone (IANA)" hint="Day boundaries and timestamps use this timezone.">
              <Input id="rp-tz" required list="rp-tz-list" value={tz} onChange={(e) => setTz(e.target.value)} />
              <datalist id="rp-tz-list">{TZ_SUGGESTIONS.map((z) => <option key={z} value={z} />)}</datalist>
            </Field>
          </div>
          {!clientError && (
            <p className="text-xs text-muted-foreground" data-testid="period-summary">
              {fmtDate(start)} 00:00 – {fmtDate(end)} 24:00 ({tz}) · {span} day{span === 1 ? "" : "s"}
            </p>
          )}
        </fieldset>

        <div className="grid gap-3 sm:grid-cols-3">
          <Field id="rp-title" label="Title (optional)" className="sm:col-span-2">
            <Input id="rp-title" maxLength={200} placeholder={selected?.label} value={title} onChange={(e) => setTitle(e.target.value)} />
          </Field>
        </div>

        {selected?.key === "audit_trail" && (
          <fieldset>
            <legend className="mb-1.5 text-xs font-medium text-muted-foreground">Audit categories (none selected = all)</legend>
            <div className="flex flex-wrap gap-x-4 gap-y-1.5">
              {CATEGORIES.map((c) => (
                <label key={c} className="flex items-center gap-2 text-xs">
                  <Checkbox checked={categories.includes(c)} aria-label={c}
                    onCheckedChange={(v) => setCategories(v === true ? [...categories, c] : categories.filter((x) => x !== c))} />
                  {c.replace("_", " ")}
                </label>
              ))}
            </div>
          </fieldset>
        )}

        <FormError lines={errors ?? (clientError ? [clientError] : null)} />
        <div className="flex items-center gap-3">
          <Button type="submit" disabled={!selected || !!clientError || generate.isPending}>
            {generate.isPending ? <Loader2 className="size-4 animate-spin" /> : <Download className="size-4" />}
            Generate PDF
          </Button>
          <span className="text-[11px] text-subtle">The report is stored with its SHA-256 digest and the action is audited.</span>
        </div>
      </form>
    </Panel>
  )
}

function HistoryPanel() {
  const [page, setPage] = useState(1)
  const q = useQuery({
    queryKey: ["reports", "list", page],
    queryFn: () => api<Page<Report>>("/reports", { query: { page, page_size: 15 } }),
    placeholderData: keepPreviousData,
  })
  return (
    <Panel title="Generated reports" description="Reports of types you are permitted to access" bodyClassName="p-0">
      {q.isPending ? <LoadingState /> : q.isError ? <ErrorState error={q.error} onRetry={() => void q.refetch()} /> :
        q.data.items.length === 0 ? <EmptyState title="No reports generated yet" /> : (
          <>
            <div className="overflow-x-auto">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Report</TableHead>
                    <TableHead>Period</TableHead>
                    <TableHead className="hidden lg:table-cell">Generated</TableHead>
                    <TableHead className="hidden md:table-cell">Size</TableHead>
                    <TableHead className="hidden xl:table-cell">SHA-256</TableHead>
                    <TableHead className="text-right">Download</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {q.data.items.map((r) => (
                    <TableRow key={r.id}>
                      <TableCell>
                        <p className="font-medium">{r.title}</p>
                        <p className="text-[11px] text-muted-foreground">{r.type_label}
                          {r.parameters.categories && <> · {r.parameters.categories.join(", ")}</>}</p>
                      </TableCell>
                      <TableCell className="text-xs whitespace-nowrap">
                        {r.parameters.start && r.parameters.end ? `${fmtDate(r.parameters.start)} – ${fmtDate(r.parameters.end)}` : "—"}
                        <span className="block text-[11px] text-subtle">{r.timezone}</span>
                      </TableCell>
                      <TableCell className="hidden text-xs lg:table-cell">
                        {formatDateTime(r.created_at)}
                        <span className="block text-[11px] text-subtle">{r.generated_by_label}</span>
                      </TableCell>
                      <TableCell className="hidden text-xs md:table-cell">{r.page_count} pages · {size(r.file_size)}</TableCell>
                      <TableCell className="hidden xl:table-cell">
                        <Badge variant="outline" className="font-mono" title={r.sha256}>{r.sha256.slice(0, 12)}…</Badge>
                      </TableCell>
                      <TableCell className="text-right">
                        <Button variant="outline" size="sm" asChild>
                          <a href={`/api/v1/reports/${r.id}/download`} aria-label={`Download ${r.title}`}><Download className="size-3.5" /> PDF</a>
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
            <Pagination page={page} pageSize={15} total={q.data.total} onPage={setPage} />
          </>
        )}
    </Panel>
  )
}
