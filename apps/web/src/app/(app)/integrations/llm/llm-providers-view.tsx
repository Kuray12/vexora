"use client"

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import Link from "next/link"
import {
  Activity, CheckCircle2, ChevronDown, Cloud, Coins, EyeOff, GitFork, Loader2, Plus, PlugZap, Server, Settings2, ShieldCheck,
  Trash2, XCircle, Zap,
} from "lucide-react"
import { usePathname, useRouter, useSearchParams } from "next/navigation"
import { useState, type FormEvent } from "react"
import { toast } from "sonner"

import { Field, FormError } from "@/components/auth/form-bits"
import { PromptCaching, TokenUsage, UsageToolbar, type UsageFilter } from "@/components/ai-intelligence/ai-usage"
import { VendorLogo } from "@/components/integrations/vendor-logo"
import { ConfirmDialog } from "@/components/common/confirm-dialog"
import { PageHeader } from "@/components/layout/page-header"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import {
  Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle,
} from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Panel } from "@/components/ui/panel"
import { EmptyState, ErrorState, LoadingState } from "@/components/ui/states"
import { Switch } from "@/components/ui/switch"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import type { AIInvocation, AIProvider, ProviderKind, ProviderTestResult } from "@/lib/ai"
import { api, errorLines } from "@/lib/api"
import { formatDateTime, formatRelative } from "@/lib/format"
import { toastError } from "@/lib/hooks"
import type { Page } from "@/lib/types"
import { cn } from "@/lib/utils"

const KIND_ICON = { anthropic: Cloud, openai_compatible: Cloud, ollama: Server } as const
const TABS = [
  { key: "providers", label: "Providers", icon: Server },
  { key: "routing", label: "Routing", icon: GitFork },
  { key: "usage", label: "Token usage", icon: Coins },
  { key: "caching", label: "Prompt caching", icon: Zap },
  { key: "activity", label: "Activity", icon: Activity },
] as const

function Summary({ icon: Icon, label, value, sub, tone }: { icon: typeof Server; label: string; value: React.ReactNode; sub: React.ReactNode; tone?: string }) {
  return (
    <div className="flex items-start gap-3 rounded-xl border bg-card p-4 shadow-xs">
      <span className={cn("flex size-9 shrink-0 items-center justify-center rounded-lg bg-primary/10 text-primary", tone)}><Icon className="size-4" aria-hidden /></span>
      <div className="min-w-0">
        <p className="text-[11px] font-medium tracking-wide text-subtle uppercase">{label}</p>
        <p className="mt-0.5 truncate text-sm font-semibold">{value}</p>
        <p className="truncate text-[11px] text-muted-foreground">{sub}</p>
      </div>
    </div>
  )
}

function Checks({ result }: { result: ProviderTestResult }) {
  return (
    <ul className="flex flex-col gap-1.5" data-testid="provider-checks">
      {result.checks.map((ch) => (
        <li key={ch.key} className="flex items-start gap-2 text-xs">
          {ch.ok ? <CheckCircle2 className="mt-0.5 size-3.5 shrink-0 text-sev-low" /> : <XCircle className="mt-0.5 size-3.5 shrink-0 text-sev-critical" />}
          <span className="min-w-0"><span className="font-medium">{ch.label}</span>: <span className="break-words text-muted-foreground">{ch.detail}</span></span>
        </li>
      ))}
    </ul>
  )
}

export function LlmProvidersView() {
  const qc = useQueryClient()
  const [adding, setAdding] = useState<ProviderKind | null>(null)
  const [editing, setEditing] = useState<AIProvider | null>(null)
  const [confirm, setConfirm] = useState<{ kind: "activate" | "delete"; p: AIProvider } | null>(null)
  const kinds = useQuery({ queryKey: ["ai", "kinds"], queryFn: () => api<ProviderKind[]>("/ai/provider-kinds"), staleTime: 300_000 })
  const providers = useQuery({ queryKey: ["ai", "providers"], queryFn: () => api<AIProvider[]>("/ai/providers") })
  const calls = useQuery({
    queryKey: ["ai", "invocations"],
    queryFn: () => api<Page<AIInvocation>>("/ai/invocations", { query: { page_size: 20 } }),
    refetchInterval: 15_000,
  })
  const refresh = () => { void qc.invalidateQueries({ queryKey: ["ai"] }) }
  const kindOf = (k: string) => kinds.data?.find((x) => x.kind === k)

  const test = useMutation({
    mutationFn: (p: AIProvider) => api<ProviderTestResult>(`/ai/providers/${p.id}/test`, { method: "POST" }),
    onSuccess: (r) => { refresh(); if (r.ok) toast.success("Connection test passed"); else toast.error("Connection test failed") },
    onError: (e) => toastError(e),
  })

  async function setActive(p: AIProvider, active: boolean) {
    try {
      await api(`/ai/providers/${p.id}`, { method: "PATCH", body: { active } })
      refresh()
      toast.success(active ? `${p.name} is enabled` : `${p.name} is disabled`)
    } catch (e) { toastError(e); throw e }
  }

  const active = providers.data?.find((p) => p.active && p.is_default) ?? providers.data?.find((p) => p.active)
  const enabledCount = providers.data?.filter((p) => p.active).length ?? 0
  async function makeDefault(p: AIProvider) {
    try { await api(`/ai/providers/${p.id}/default`, { method: "POST" }); refresh(); toast.success(`${p.name} is now the default provider`) } catch (e) { toastError(e) }
  }

  const router = useRouter()
  const pathname = usePathname()
  const params = useSearchParams()
  const tab = TABS.some((t) => t.key === params.get("tab")) ? params.get("tab")! : "providers"
  const setTab = (t: string) => router.replace(`${pathname}?tab=${t}`, { scroll: false })
  const [picking, setPicking] = useState(false)
  const [usage, setUsage] = useState<UsageFilter>({ range: "7d", mine: false })
  const kindsGrid = kinds.isPending ? <LoadingState /> : kinds.isError ? <ErrorState error={kinds.error} /> : (
            <ul className="grid gap-3 md:grid-cols-3" data-testid="provider-kinds">
              {kinds.data.map((k) => {
                const Icon = KIND_ICON[k.kind]
                return (
                  <li key={k.kind} className="flex flex-col gap-2 rounded-lg border p-3" data-testid={`kind-${k.kind}`}>
                    <div className="flex items-start gap-3">
                      {k.kind === "openai_compatible" ? <div className="flex size-9 shrink-0 items-center justify-center rounded-md border bg-muted"><Icon className="size-4 text-muted-foreground" /></div> : <VendorLogo vendor={k.kind} size={36} />}
                      <div className="min-w-0"><p className="font-medium">{k.label}</p><p className="text-xs text-muted-foreground">{k.description}</p></div>
                    </div>
                    <div className="mt-auto flex items-center justify-between pt-1">
                      <Badge variant="outline">{k.location}</Badge>
                      <Button size="sm" variant="outline" onClick={() => { setPicking(false); setAdding(k) }}><Plus className="size-3.5" /> Connect</Button>
                    </div>
                  </li>
                )
              })}
            </ul>
  )

  return (
    <>
      <PageHeader
        title="LLM Providers"
        description="The models behind VEXORA's AI agents: connect providers, route tasks between them, and watch token usage and caching."
        actions={<Button size="sm" onClick={() => setPicking(true)}><Plus className="size-3.5" /> Connect provider</Button>}
      />
      <div className="flex flex-col gap-5">
        <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4" data-testid="llm-summary">
          <Summary icon={Cloud} label="Default model" value={active ? active.name : "None"} sub={active ? <span className="font-mono">{active.model}</span> : "agents run without AI"} tone={active ? undefined : "bg-sev-medium/10 text-sev-medium"} />
          <Summary icon={Server} label="Providers" value={`${enabledCount} enabled`} sub={`${providers.data?.length ?? 0} configured`} />
          <Summary icon={active?.validated ? CheckCircle2 : XCircle} label="Connection" value={!active ? "—" : active.validated ? "Validated" : "Re-test required"} sub={active?.validated ? "last connection test passed" : "agents only use tested providers"} tone={active && !active.validated ? "bg-sev-critical/10 text-sev-critical" : "bg-emerald-500/10 text-emerald-500"} />
          <Summary icon={ShieldCheck} label="Data protection" value={!active ? "—" : active.pseudonymize ? "Masking on" : "Masking off"} sub={active?.pseudonymize ? "hosts, users, IPs replaced before sending" : "evidence is sent as collected"} tone={active && !active.pseudonymize ? "bg-sev-medium/10 text-sev-medium" : undefined} />
        </div>

        <Tabs value={tab} onValueChange={(v) => setTab(String(v))}>
          <div className="flex flex-wrap items-center justify-between gap-3 border-b">
            <TabsList variant="line" className="h-10">
              {TABS.map((t) => <TabsTrigger key={t.key} value={t.key} className="px-3"><t.icon className="size-3.5" />{t.label}</TabsTrigger>)}
            </TabsList>
            {(tab === "usage" || tab === "caching") && <div className="pb-1.5"><UsageToolbar f={usage} onChange={setUsage} /></div>}
          </div>

          <TabsContent value="providers" className="pt-4">
            {providers.isPending ? <LoadingState /> : providers.isError ? <ErrorState error={providers.error} onRetry={() => void providers.refetch()} /> : providers.data.length === 0 ? (
              <div className="rounded-xl border bg-card p-5">
                <p className="text-sm font-semibold">Connect your first AI provider</p>
                <p className="mb-4 text-xs text-muted-foreground">Choose where the model runs. API keys are encrypted and never shown again.</p>
                {kindsGrid}
              </div>
            ) : (
          <section className="grid gap-3 lg:grid-cols-2">
              {providers.data.map((p) => (
                <ProviderCard key={p.id} p={p} kind={kindOf(p.kind)} testing={test.isPending && test.variables?.id === p.id}
                  onTest={() => test.mutate(p)} onEdit={() => setEditing(p)}
                  onActivate={() => setConfirm({ kind: "activate", p })} onDeactivate={() => void setActive(p, false).catch(() => {})}
                  onDefault={() => void makeDefault(p)}
                  onDelete={() => setConfirm({ kind: "delete", p })} />
              ))}
            </section>
            )}
          </TabsContent>

          <TabsContent value="routing" className="pt-4">
            {enabledCount > 0 ? <Routing providers={providers.data ?? []} onSaved={refresh} /> : <div className="rounded-xl border bg-card"><EmptyState title="No enabled provider">Enable a provider first; then tasks can be routed to it.</EmptyState></div>}
          </TabsContent>

          <TabsContent value="usage" className="pt-4">{tab === "usage" && <TokenUsage f={usage} />}</TabsContent>
          <TabsContent value="caching" className="pt-4">{tab === "caching" && <PromptCaching f={usage} />}</TabsContent>

          <TabsContent value="activity" className="pt-4">
        <Panel title="Recent AI calls" description="Every gateway call is recorded: model, status, latency, tokens and how many values were masked. Prompts are stored only as a hash." bodyClassName="p-0">
            {calls.isPending ? <LoadingState /> : calls.isError ? <ErrorState error={calls.error} /> : calls.data.items.length === 0 ? <EmptyState title="No AI calls yet">Calls appear here once an active provider is used by an agent.</EmptyState> : (
              <div className="overflow-x-auto">
                <Table>
                  <TableHeader><TableRow>
                    <TableHead>Time</TableHead><TableHead>Task</TableHead><TableHead>Model</TableHead><TableHead>Status</TableHead>
                    <TableHead className="text-right">Latency</TableHead><TableHead className="text-right">Tokens in/out</TableHead><TableHead className="text-right">Masked</TableHead><TableHead>Run</TableHead>
                  </TableRow></TableHeader>
                  <TableBody>
                    {calls.data.items.map((c) => (
                      <TableRow key={c.id}>
                        <TableCell className="text-xs whitespace-nowrap" title={formatDateTime(c.created_at)}>{formatRelative(c.created_at)}</TableCell>
                        <TableCell className="font-mono text-[11px]">{c.task}</TableCell>
                        <TableCell className="font-mono text-[11px]">{c.model}</TableCell>
                        <TableCell title={c.error ?? undefined}>
                          {c.status === "succeeded" ? <Badge variant="success">{c.attempts > 1 ? "succeeded (retry)" : "succeeded"}</Badge> : <Badge variant="critical">{c.status.replace("_", " ")}</Badge>}
                        </TableCell>
                        <TableCell className="tabular text-right text-xs">{c.latency_ms != null ? `${(c.latency_ms / 1000).toFixed(1)} s` : "—"}</TableCell>
                        <TableCell className="tabular text-right text-xs">{c.input_tokens ?? "—"} / {c.output_tokens ?? "—"}</TableCell>
                        <TableCell className="tabular text-right text-xs">{c.pseudonymized ? c.entities_masked : "off"}</TableCell>
                        <TableCell className="text-xs">{c.run_id ? <Link className="text-primary hover:underline" href={`/ai/executions/${c.run_id}`}>open</Link> : "—"}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
            )}
          </Panel>
          </TabsContent>
        </Tabs>
      </div>

      <Dialog open={picking} onOpenChange={setPicking}>
        <DialogContent className="sm:max-w-3xl">
          <DialogHeader><DialogTitle>Connect a provider</DialogTitle>
            <DialogDescription>Choose where the model runs. API keys are encrypted and never shown again.</DialogDescription></DialogHeader>
          {kindsGrid}
        </DialogContent>
      </Dialog>

      {adding && <ProviderFormDialog key={adding.kind} kind={adding} onClose={() => setAdding(null)} onSaved={refresh} />}
      {editing && <SettingsDialog key={editing.id} p={editing} kind={kindOf(editing.kind)} onClose={() => setEditing(null)} onSaved={refresh} />}
      <ConfirmDialog open={confirm?.kind === "activate"} onOpenChange={(o) => !o && setConfirm(null)}
        title="Enable AI provider" confirmLabel="Enable"
        description={confirm?.p ? `Agents will send alert evidence to ${confirm.p.name} (${kindOf(confirm.p.kind)?.location ?? confirm.p.kind}, model ${confirm.p.model}). ${confirm.p.pseudonymize ? "Hostnames, users, IPs, domains, URLs and e-mail addresses are replaced with placeholders before sending." : "Masking is OFF: evidence is sent as collected."} Other enabled providers stay enabled; tasks go to the default unless routed.` : ""}
        onConfirm={() => setActive(confirm!.p, true)} />
      <ConfirmDialog open={confirm?.kind === "delete"} onOpenChange={(o) => !o && setConfirm(null)} destructive
        title="Delete AI provider" confirmLabel="Delete"
        description="The provider and its stored API key are deleted. The history of AI calls is kept."
        onConfirm={async () => {
          try { await api(`/ai/providers/${confirm!.p.id}`, { method: "DELETE" }); refresh() } catch (e) { toastError(e); throw e }
        }} />
    </>
  )
}

function ProviderCard({ p, kind, testing, onTest, onEdit, onActivate, onDeactivate, onDefault, onDelete }: {
  p: AIProvider; kind?: ProviderKind; testing: boolean
  onTest: () => void; onEdit: () => void; onActivate: () => void; onDeactivate: () => void; onDefault: () => void; onDelete: () => void
}) {
  const [open, setOpen] = useState(false)
  return (
    <div className="flex flex-col gap-3 rounded-lg border bg-card p-4" data-testid="provider-card">
      <div className="flex items-start gap-3">
        <VendorLogo vendor={p.kind} size={36} />
        <div className="min-w-0 flex-1">
          <p className="truncate font-medium">{p.name}</p>
          <p className="truncate font-mono text-[11px] text-muted-foreground">{p.model} · {p.base_url}</p>
        </div>
        <span className="flex gap-1">{p.active && p.is_default && <Badge variant="info">Default</Badge>}{p.active ? <Badge variant="success">Enabled</Badge> : <Badge variant="outline">Disabled</Badge>}</span>
      </div>
      <div className="flex flex-wrap gap-1.5">
        <Badge variant="outline">{kind?.label ?? p.kind}</Badge>
        {p.validated ? <Badge variant="success">Connection validated</Badge> : <Badge variant="warning">Not yet validated</Badge>}
        {p.pseudonymize ? <Badge variant="secondary"><EyeOff /> Masks entity values</Badge> : <Badge variant="outline">Sends unmasked evidence</Badge>}
      </div>
      <p className="text-[11px] text-subtle">
        Limit {p.max_calls_per_hour} calls/hour · max {p.max_output_tokens} output tokens · timeout {p.timeout_seconds}s
        {p.last_test_at && <> · tested {formatRelative(p.last_test_at)}</>}
      </p>
      {p.last_test_result && (
        <div>
          <button type="button" onClick={() => setOpen((o) => !o)} className="flex items-center gap-1 text-[11px] text-primary hover:underline">
            <ChevronDown className={cn("size-3 transition-transform", open && "rotate-180")} /> Last test: {p.last_test_result.ok ? "passed" : "failed"}
          </button>
          {open && <div className="mt-2"><Checks result={p.last_test_result} /></div>}
        </div>
      )}
      <div className="flex flex-wrap gap-2 border-t pt-3">
        <Button size="sm" variant="outline" onClick={onTest} disabled={testing}>{testing ? <Loader2 className="size-3.5 animate-spin" /> : <PlugZap className="size-3.5" />} Test connection</Button>
        {p.active
          ? <Button size="sm" variant="outline" onClick={onDeactivate}>Disable</Button>
          : <Button size="sm" onClick={onActivate} disabled={!p.validated} title={p.validated ? undefined : "Run a successful connection test first"}>Enable</Button>}
        {p.active && !p.is_default && <Button size="sm" variant="outline" onClick={onDefault}>Make default</Button>}
        <Button size="sm" variant="ghost" onClick={onEdit}><Settings2 className="size-3.5" /> Settings</Button>
        <Button size="sm" variant="ghost" className="ml-auto text-sev-critical" onClick={onDelete}><Trash2 className="size-3.5" /> Delete</Button>
      </div>
    </div>
  )
}

type Values = Record<string, string>

function LimitFields({ v, set }: { v: Values; set: (k: string, x: string) => void }) {
  return (
    <div className="grid gap-3 sm:grid-cols-3">
      <Field id="ai-rate" label="Max calls / hour"><Input id="ai-rate" type="number" min={1} max={10000} value={v.max_calls_per_hour} onChange={(e) => set("max_calls_per_hour", e.target.value)} /></Field>
      <Field id="ai-tok" label="Max output tokens"><Input id="ai-tok" type="number" min={256} max={64000} value={v.max_output_tokens} onChange={(e) => set("max_output_tokens", e.target.value)} /></Field>
      <Field id="ai-to" label="Timeout (s)"><Input id="ai-to" type="number" min={5} max={600} value={v.timeout_seconds} onChange={(e) => set("timeout_seconds", e.target.value)} /></Field>
    </div>
  )
}

function MaskSwitch({ checked, onChange, local }: { checked: boolean; onChange: (b: boolean) => void; local: boolean }) {
  return (
    <div className="flex items-start justify-between gap-3 rounded-md border px-3 py-2">
      <div>
        <p className="text-[13px]">Mask entity values before sending</p>
        <p className="text-[11px] text-muted-foreground">Hostnames, users, IPs, domains, URLs and e-mail addresses become placeholders such as &lt;HOST_1&gt; and are restored in the answer.
          {!checked && !local && <span className="text-sev-medium"> Off: alert evidence leaves your network unmasked.</span>}</p>
      </div>
      <Switch checked={checked} onCheckedChange={onChange} aria-label="Mask entity values before sending" />
    </div>
  )
}

/** Public OpenAI-compatible endpoints (the API shape VEXORA speaks); the model ID stays editable. */
const PRESETS: { name: string; url: string }[] = [
  { name: "OpenAI", url: "https://api.openai.com/v1" },
  { name: "DeepSeek", url: "https://api.deepseek.com/v1" },
  { name: "Google Gemini", url: "https://generativelanguage.googleapis.com/v1beta/openai" },
  { name: "Mistral AI", url: "https://api.mistral.ai/v1" },
  { name: "Groq", url: "https://api.groq.com/openai/v1" },
  { name: "OpenRouter", url: "https://openrouter.ai/api/v1" },
  { name: "Together AI", url: "https://api.together.xyz/v1" },
  { name: "NVIDIA NIM", url: "https://integrate.api.nvidia.com/v1" },
  { name: "Moonshot (Kimi)", url: "https://api.moonshot.ai/v1" },
  { name: "Alibaba Qwen (DashScope)", url: "https://dashscope-intl.aliyuncs.com/compatible-mode/v1" },
]

function ProviderFormDialog({ kind, onClose, onSaved }: { kind: ProviderKind; onClose: () => void; onSaved: () => void }) {
  const [name, setName] = useState(kind.label)
  const [values, setValues] = useState<Values>(() => ({
    ...Object.fromEntries(kind.fields.map((f) => [f.key, f.default ?? ""])),
    max_calls_per_hour: "200", max_output_tokens: "4000", timeout_seconds: "120",
  }))
  const [mask, setMask] = useState(kind.default_pseudonymize)
  const [advanced, setAdvanced] = useState(false)
  const [draft, setDraft] = useState<ProviderTestResult | null>(null)
  const [errors, setErrors] = useState<string[] | null>(null)
  const set = (k: string, v: string) => { setValues((s) => ({ ...s, [k]: v })); setDraft(null) }

  function body() {
    const b: Record<string, unknown> = { name, kind: kind.kind, pseudonymize: mask }
    for (const f of kind.fields) if (values[f.key]?.trim()) b[f.key] = values[f.key].trim()
    for (const k of ["max_calls_per_hour", "max_output_tokens", "timeout_seconds"]) if (values[k]) b[k] = Number(values[k])
    return b
  }
  const testDraft = useMutation({
    mutationFn: () => api<ProviderTestResult>("/ai/provider-tests", { method: "POST", body: body() }),
    onMutate: () => { setErrors(null); setDraft(null) },
    onSuccess: setDraft,
    onError: (e) => setErrors(errorLines(e)),
  })
  const save = useMutation({
    mutationFn: async () => {
      const p = await api<AIProvider>("/ai/providers", { method: "POST", body: body() })
      // Re-run a passing pre-save test on the stored provider so "validated" reflects what was saved.
      if (draft?.ok) await api(`/ai/providers/${p.id}/test`, { method: "POST" }).catch(() => undefined)
      return p
    },
    onSuccess: () => {
      setValues((s) => ({ ...s, api_key: "" }))
      onSaved()
      toast.success(draft?.ok ? "Provider saved and tested. Activate it when ready." : "Provider saved. Test it, then activate it.")
      onClose()
    },
    onError: (e) => setErrors(errorLines(e)),
  })
  function submit(e: FormEvent) { e.preventDefault(); setErrors(null); save.mutate() }
  const main = kind.fields.filter((f) => !f.advanced)
  const extra = kind.fields.filter((f) => f.advanced)
  const field = (f: ProviderKind["fields"][number]) => (
    <Field key={f.key} id={`ai-${f.key}`} label={f.label + (f.required ? "" : " (optional)")} hint={f.help}>
      <Input id={`ai-${f.key}`} required={f.required} type={f.type === "password" ? "password" : "text"}
        autoComplete={f.type === "password" ? "new-password" : "off"} className={cn(f.type !== "password" && "font-mono")}
        placeholder={f.placeholder} value={values[f.key] ?? ""} onChange={(e) => set(f.key, e.target.value)} />
    </Field>
  )

  return (
    <Dialog open onOpenChange={(o) => !o && !save.isPending && onClose()}>
      <DialogContent className="max-h-[92svh] overflow-y-auto sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>Connect {kind.label}</DialogTitle>
          <DialogDescription>{kind.description}</DialogDescription>
        </DialogHeader>
        <form id="ai-form" onSubmit={submit} className="flex flex-col gap-4">
          {kind.kind === "openai_compatible" && (
            <Field id="ai-preset" label="Preset" hint="Fills the name and endpoint; check the model ID in your provider's documentation.">
              <select id="ai-preset" className="h-9 rounded-md border bg-background px-2 text-sm" defaultValue=""
                onChange={(e) => { const pr = PRESETS.find((x) => x.name === e.target.value); if (pr) { setName(pr.name); set("base_url", pr.url) } }}>
                <option value="">Custom endpoint</option>
                {PRESETS.map((x) => <option key={x.name} value={x.name}>{x.name}</option>)}
              </select>
            </Field>
          )}
          <Field id="ai-name" label="Name"><Input id="ai-name" required minLength={3} value={name} onChange={(e) => setName(e.target.value)} /></Field>
          {main.map(field)}
          <MaskSwitch checked={mask} onChange={(b) => { setMask(b); setDraft(null) }} local={kind.kind === "ollama"} />
          <button type="button" onClick={() => setAdvanced((a) => !a)} aria-expanded={advanced} className="flex items-center gap-1 self-start text-xs text-primary hover:underline">
            <ChevronDown className={cn("size-3.5 transition-transform", advanced && "rotate-180")} /> Advanced settings
          </button>
          {advanced && <div className="flex flex-col gap-3 rounded-md border p-3">{extra.map(field)}<LimitFields v={values} set={set} /></div>}
          {draft && (
            <div className="rounded-md border p-3" role="status" data-testid="draft-test-result">
              <p className={cn("mb-2 text-sm font-medium", draft.ok ? "text-sev-low" : "text-sev-critical")}>{draft.ok ? "Connection test passed" : "Connection test failed"}</p>
              <Checks result={draft} />
              <p className="mt-2 text-[11px] text-subtle">Nothing has been saved yet.</p>
            </div>
          )}
          <FormError lines={errors} />
        </form>
        <DialogFooter>
          <Button variant="outline" onClick={onClose} disabled={save.isPending}>Cancel</Button>
          <Button type="button" variant="outline" disabled={testDraft.isPending || save.isPending} onClick={() => {
            const form = document.getElementById("ai-form") as HTMLFormElement | null
            if (form && !form.reportValidity()) return
            testDraft.mutate()
          }}>{testDraft.isPending ? <Loader2 className="size-4 animate-spin" /> : <PlugZap className="size-4" />} Test connection</Button>
          <Button type="submit" form="ai-form" disabled={save.isPending || testDraft.isPending}>{save.isPending && <Loader2 className="size-4 animate-spin" />} Save provider</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function SettingsDialog({ p, kind, onClose, onSaved }: { p: AIProvider; kind?: ProviderKind; onClose: () => void; onSaved: () => void }) {
  const [values, setValues] = useState<Values>({
    name: p.name, model: p.model, base_url: p.base_url, api_key: "",
    max_calls_per_hour: String(p.max_calls_per_hour), max_output_tokens: String(p.max_output_tokens), timeout_seconds: String(p.timeout_seconds),
  })
  const [mask, setMask] = useState(p.pseudonymize)
  const [errors, setErrors] = useState<string[] | null>(null)
  const set = (k: string, v: string) => setValues((s) => ({ ...s, [k]: v }))
  // The server refuses to send a stored key to a new URL: it must be re-entered with the change.
  const urlChanged = values.base_url.trim().replace(/\/+$/, "") !== p.base_url
  const needsKey = p.api_key_configured && urlChanged && !values.api_key.trim()
  const save = useMutation({
    mutationFn: () => api<AIProvider>(`/ai/providers/${p.id}`, {
      method: "PATCH",
      body: {
        name: values.name, model: values.model, base_url: values.base_url, pseudonymize: mask,
        max_calls_per_hour: Number(values.max_calls_per_hour), max_output_tokens: Number(values.max_output_tokens),
        timeout_seconds: Number(values.timeout_seconds),
        ...(values.api_key.trim() ? { api_key: values.api_key.trim(), replace_api_key: true } : {}),
      },
    }),
    onSuccess: (r) => {
      onSaved()
      toast.success(r.validated ? "Settings saved" : "Settings saved. Run a new connection test before agents use this provider.")
      onClose()
    },
    onError: (e) => setErrors(errorLines(e)),
  })
  return (
    <Dialog open onOpenChange={(o) => !o && !save.isPending && onClose()}>
      <DialogContent className="max-h-[92svh] overflow-y-auto sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>{p.name} settings</DialogTitle>
          <DialogDescription>Changing the URL, model or API key requires a new connection test.</DialogDescription>
        </DialogHeader>
        <form
          id="ai-settings"
          onSubmit={(e) => {
            e.preventDefault()
            if (needsKey) { setErrors(["Re-enter the API key: the stored key is never sent to a new URL."]); return }
            setErrors(null)
            save.mutate()
          }}
          className="flex flex-col gap-3"
        >
          <Field id="st-name" label="Name"><Input id="st-name" required minLength={3} value={values.name} onChange={(e) => set("name", e.target.value)} /></Field>
          <Field id="st-model" label="Model"><Input id="st-model" required className="font-mono" value={values.model} onChange={(e) => set("model", e.target.value)} /></Field>
          <Field id="st-url" label="URL"><Input id="st-url" required className="font-mono" value={values.base_url} onChange={(e) => set("base_url", e.target.value)} /></Field>
          <Field id="st-key" label="Replace API key (optional)" hint={!p.api_key_configured ? "No key stored." : needsKey ? "The URL changed: re-enter the API key to save." : `A key is stored (updated ${formatDateTime(p.api_key_updated_at)}). Leave empty to keep it; changing the URL requires re-entering it.`}>
            <Input id="st-key" type="password" autoComplete="new-password" value={values.api_key} onChange={(e) => set("api_key", e.target.value)} />
          </Field>
          <MaskSwitch checked={mask} onChange={setMask} local={kind?.kind === "ollama"} />
          <LimitFields v={values} set={set} />
          <FormError lines={errors} />
        </form>
        <DialogFooter>
          <Button variant="outline" onClick={onClose} disabled={save.isPending}>Cancel</Button>
          <Button type="submit" form="ai-settings" disabled={save.isPending}>{save.isPending && <Loader2 className="size-4 animate-spin" />} Save</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

interface RoutingGroup { key: string; label: string; route: string | null; effective: { id: string; name: string; model: string } | null }

function Routing({ providers, onSaved }: { providers: AIProvider[]; onSaved: () => void }) {
  const q = useQuery({ queryKey: ["ai", "routing"], queryFn: () => api<{ groups: RoutingGroup[]; fallback: boolean }>("/ai/routing") })
  const [routes, setRoutes] = useState<Record<string, string> | null>(null)
  const [fallback, setFallback] = useState<boolean | null>(null)
  const enabled = providers.filter((p) => p.active)
  const current = routes ?? Object.fromEntries((q.data?.groups ?? []).map((g) => [g.key, g.route ?? ""]))
  const fb = fallback ?? q.data?.fallback ?? false
  const save = useMutation({
    mutationFn: () => api("/ai/routing", { method: "PUT", body: { routes: Object.fromEntries(Object.entries(current).filter(([, v]) => v)), fallback: fb } }),
    onSuccess: () => { toast.success("Routing saved"); setRoutes(null); setFallback(null); void q.refetch(); onSaved() },
    onError: (e) => toastError(e),
  })
  return (
    <Panel title="Task routing" description="Send each kind of AI task to a specific provider; everything else uses the default.">
      {q.isPending ? <LoadingState /> : (
        <div className="flex flex-col gap-3 text-xs" data-testid="ai-routing">
          <div className="grid gap-2 sm:grid-cols-2 xl:grid-cols-3">
            {(q.data?.groups ?? []).map((g) => (
              <label key={g.key} className="flex flex-col gap-1 rounded-md border p-2.5">
                <span className="font-medium">{g.label}</span>
                <select className="h-8 rounded-md border bg-background px-2" value={current[g.key] ?? ""} onChange={(e) => setRoutes({ ...current, [g.key]: e.target.value })}>
                  <option value="">Default provider</option>
                  {enabled.map((p) => <option key={p.id} value={p.id}>{p.name} · {p.model}</option>)}
                </select>
                <span className="text-[11px] text-subtle">Now: {g.effective ? `${g.effective.name} (${g.effective.model})` : "no provider: rule-based only"}</span>
              </label>
            ))}
          </div>
          <label className="flex items-start gap-2">
            <Switch checked={fb} onCheckedChange={setFallback} />
            <span><span className="font-medium">Fall back to another enabled provider when a call fails</span>
              <span className="block text-subtle">Off by default: with fallback on, evidence meant for one provider (for example a local model) may be sent to another (for example a cloud model).</span></span>
          </label>
          <div><Button size="sm" onClick={() => save.mutate()} disabled={save.isPending || (routes === null && fallback === null)}>Save routing</Button></div>
        </div>
      )}
    </Panel>
  )
}
