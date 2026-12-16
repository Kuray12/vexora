"use client"

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { usePathname, useRouter, useSearchParams } from "next/navigation"
import { useState, type FormEvent, type ReactNode } from "react"
import {
  AlertTriangle, BellRing, CheckCircle2, Hash, History, Link2, Loader2, Lock, LockOpen, Mail, Plus, Send, Terminal, Trash2, XCircle,
} from "lucide-react"
import { toast } from "sonner"

import { Field, FormError } from "@/components/auth/form-bits"
import { VendorLogo } from "@/components/integrations/vendor-logo"
import { EmbeddedHeader, PageHeader } from "@/components/layout/page-header"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { EmptyState, ErrorState, LoadingState } from "@/components/ui/states"
import { Switch } from "@/components/ui/switch"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { api, errorLines } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import { formatRelative } from "@/lib/format"
import { cn } from "@/lib/utils"

import { TelegramView } from "../telegram/telegram-view"

type Kind = "telegram" | "email" | "slack" | "discord"
interface Rules { events: string[]; min_severity: string }
interface Channel {
  id: string; kind: Kind; name: string; enabled: boolean; config: Record<string, unknown>; rules: Rules; has_secret: boolean
  last_sent_at: string | null; last_error: string | null; sent_7d: number; failed_7d: number; pending: number
}
interface Overview { settings: { public_url: string | null }; events: { key: string; label: string }[]; severities: string[]; channels: Channel[] }
interface Delivery { id: string; channel: string; kind: Kind; event: string; title: string; severity: string; status: string; attempts: number; error: string | null; created_at: string; sent_at: string | null }

const KINDS: { kind: Kind; name: string; blurb: string; commands?: boolean }[] = [
  { kind: "telegram", name: "Telegram Bot", blurb: "Messages to chats or groups, plus commands: /status, /alerts, /incidents, /case, /incident.", commands: true },
  { kind: "email", name: "Email", blurb: "HTML e-mail through your SMTP server (TLS required) to one or more recipients." },
  { kind: "slack", name: "Slack", blurb: "Formatted messages to a channel through a Slack incoming webhook." },
  { kind: "discord", name: "Discord", blurb: "Embeds colour-coded by severity through a Discord channel webhook." },
]
const SEVERITY_CHOICES: [string, string][] = [
  ["informational", "All severities"], ["low", "Low and above"], ["medium", "Medium and above"], ["high", "High and above"], ["critical", "Critical only"],
]
const SEV_TEXT: Record<string, string> = Object.fromEntries(SEVERITY_CHOICES)
const EVENT_HINT: Record<string, string> = {
  alert_triaged: "When AI triage finishes an alert: outcome, verdict, summary, findings and next steps.",
  case_verdict: "When a case gets a verdict (true/false positive, benign, inconclusive) from the AI or an analyst.",
  incident_opened: "When an incident is opened, by an analyst or automatically.",
  brand_lookalike: "When Brand Monitoring finds a high-risk lookalike of your domain (new, or newly risky).",
  sla_breach: "When an incident or case target (acknowledge, contain, close, verdict) is about to be missed or has been missed. Severity follows the incident priority (P1 = critical).",
}

function KindIcon({ kind, size = 28 }: { kind: Kind; size?: number }) {
  if (kind === "telegram" || kind === "discord") return <VendorLogo vendor={kind} size={size} />
  const Icon = kind === "email" ? Mail : Hash
  return (
    <span className="flex shrink-0 items-center justify-center rounded-md border bg-muted text-foreground" style={{ width: size, height: size }}>
      <Icon className="size-[55%]" />
    </span>
  )
}

const TABS = [
  { key: "channels", label: "Channels", icon: BellRing },
  { key: "telegram", label: "Telegram bot & commands", icon: Terminal },
  { key: "history", label: "Delivery history", icon: History },
] as const

export function NotificationsView() {
  const router = useRouter()
  const pathname = usePathname()
  const params = useSearchParams()
  const tab = TABS.find((t) => t.key === params.get("tab"))?.key ?? "channels"
  return (
    <>
      <PageHeader title="Notifications"
        description="Send AI triage results, case verdicts and new incidents to Telegram, Email, Slack or Discord, with the full analysis. Each channel chooses which events and from which severity." />
      <Tabs value={tab} onValueChange={(v) => router.replace(`${pathname}?tab=${String(v)}`, { scroll: false })}>
        <div className="mb-5 border-b">
          <TabsList variant="line" className="h-10" data-testid="notification-tabs">
            {TABS.map((t) => <TabsTrigger key={t.key} value={t.key} className="px-3"><t.icon className="size-3.5" />{t.label}</TabsTrigger>)}
          </TabsList>
        </div>
        <TabsContent value="channels">{tab === "channels" && <ChannelsTab />}</TabsContent>
        <TabsContent value="telegram">{tab === "telegram" && <EmbeddedHeader.Provider value><TelegramView /></EmbeddedHeader.Provider>}</TabsContent>
        <TabsContent value="history">{tab === "history" && <HistoryTab />}</TabsContent>
      </Tabs>
    </>
  )
}

function ChannelsTab() {
  const { can } = useAuth()
  const q = useQuery({ queryKey: ["notifications"], queryFn: () => api<Overview>("/notifications") })
  const [adding, setAdding] = useState<Kind | null>(null)
  if (q.isPending) return <LoadingState />
  if (q.isError) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />
  const d = q.data
  return (
    <div className="grid gap-5">
      {/* also the base of password-reset and SSO links, so it is a platform setting */}
      <PublicUrl value={d.settings.public_url} canEdit={can("settings.manage")} />
      <div className="grid gap-4 lg:grid-cols-2" data-testid="notification-channels">
        {KINDS.map((k) => {
          const mine = d.channels.filter((c) => c.kind === k.kind)
          return (
            <section key={k.kind} className="flex flex-col rounded-xl border bg-card p-4" data-testid={`kind-${k.kind}`}>
              <div className="flex items-start gap-3">
                <KindIcon kind={k.kind} size={34} />
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <h2 className="text-sm font-semibold">{k.name}</h2>
                    {mine.length > 0
                      ? <Badge variant="outline" className="gap-1 border-emerald-500/40 text-emerald-600 dark:text-emerald-400"><CheckCircle2 className="size-3" /> Connected{mine.length > 1 ? ` · ${mine.length}` : ""}</Badge>
                      : <Badge variant="outline" className="text-muted-foreground">Not connected</Badge>}
                    {k.commands && <Badge variant="outline" className="gap-1"><Terminal className="size-3" /> Commands</Badge>}
                  </div>
                  <p className="mt-1 text-xs leading-relaxed text-muted-foreground">{k.blurb}</p>
                </div>
              </div>
              <div className="mt-3 flex-1 space-y-2">
                {mine.map((c) => <ChannelRow key={c.id} c={c} events={d.events} />)}
              </div>
              {can("integrations.create") && (
                <div className="mt-3">
                  <Button size="sm" variant={mine.length ? "ghost" : "outline"} onClick={() => setAdding(k.kind)} data-testid={`add-${k.kind}`}>
                    <Plus className="size-3.5" /> {mine.length ? "Add another" : "Connect"}
                  </Button>
                </div>
              )}
            </section>
          )
        })}
      </div>
      {adding && <ChannelDialog kind={adding} events={d.events} onClose={() => setAdding(null)} />}
    </div>
  )
}

function PublicUrl({ value, canEdit }: { value: string | null; canEdit: boolean }) {
  const qc = useQueryClient()
  const [url, setUrl] = useState(value ?? "")
  const save = useMutation({
    mutationFn: () => api("/notifications/settings", { method: "PUT", body: { public_url: url.trim() || null } }),
    onSuccess: () => { toast.success("Saved"); void qc.invalidateQueries({ queryKey: ["notifications"] }) },
    onError: (e) => toast.error(errorLines(e).join("; ")),
  })
  return (
    <form className="flex flex-col gap-2 rounded-xl border bg-card p-4 sm:flex-row sm:items-end" onSubmit={(e: FormEvent) => { e.preventDefault(); save.mutate() }}>
      <div className="min-w-0 flex-1">
        <label htmlFor="public-url" className="flex items-center gap-1.5 text-xs font-medium"><Link2 className="size-3.5" /> VEXORA address for links in notifications</label>
        <p className="mb-2 mt-0.5 text-[11px] text-muted-foreground">Each notification links to the alert, case or incident. Leave empty to send messages without links. Also used for password-reset and SSO links; changing it needs the “Change platform settings” permission.</p>
        <Input id="public-url" placeholder="https://vexora.example.com" value={url} disabled={!canEdit} onChange={(e) => setUrl(e.target.value)} />
      </div>
      {canEdit && <Button type="submit" variant="outline" disabled={save.isPending || url.trim() === (value ?? "")}>{save.isPending && <Loader2 className="size-3.5 animate-spin" />} Save</Button>}
    </form>
  )
}

function target(c: Channel): string {
  if (c.kind === "telegram") return ((c.config.chat_ids as string[]) ?? []).join(", ")
  if (c.kind === "email") return ((c.config.to as string[]) ?? []).join(", ")
  return c.kind === "slack" ? "Slack incoming webhook" : "Discord webhook"
}

function ChannelRow({ c, events }: { c: Channel; events: Overview["events"] }) {
  const qc = useQueryClient()
  const { can } = useAuth()
  const [editing, setEditing] = useState(false)
  const [removing, setRemoving] = useState(false)
  const toggle = useMutation({
    mutationFn: (enabled: boolean) => api(`/notifications/channels/${c.id}`, { method: "PATCH", body: { enabled } }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["notifications"] }),
    onError: (e) => toast.error(errorLines(e).join("; ")),
  })
  const test = useMutation({
    mutationFn: () => api<{ ok: boolean; error: string | null }>(`/notifications/channels/${c.id}/test`, { method: "POST" }),
    onSuccess: (r) => {
      if (r.ok) toast.success(`Test message sent to ${c.name}`)
      else toast.error(`Test failed: ${r.error}`)
      void qc.invalidateQueries({ queryKey: ["notifications"] })
    },
    onError: (e) => toast.error(errorLines(e).join("; ")),
  })
  const label = events.filter((e) => c.rules.events.includes(e.key)).map((e) => e.label)
  return (
    <div className={cn("rounded-lg border bg-background/40 p-3", !c.enabled && "opacity-70")} data-testid={`channel-${c.name}`}>
      <div className="flex items-start gap-3">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className="truncate text-[13px] font-medium">{c.name}</span>
            {!c.enabled && <Badge variant="outline" className="text-muted-foreground">Paused</Badge>}
            <Badge variant="outline" className="font-normal">{SEV_TEXT[c.rules.min_severity] ?? c.rules.min_severity}</Badge>
          </div>
          <p className="mt-0.5 truncate font-mono text-[11px] text-muted-foreground" title={target(c)}>{target(c)}</p>
          <p className="mt-1 text-[11px] text-subtle">{label.length ? label.join(" · ") : "No events selected"}</p>
          <p className="mt-1 flex flex-wrap items-center gap-x-3 text-[11px] text-muted-foreground">
            <span>{c.sent_7d} sent · {c.failed_7d} failed (7 d){c.pending ? ` · ${c.pending} queued` : ""}</span>
            {c.last_sent_at && <span>last {formatRelative(c.last_sent_at)}</span>}
          </p>
          {c.last_error && <p className="mt-1 flex items-start gap-1 text-[11px] text-sev-high"><AlertTriangle className="mt-px size-3 shrink-0" />{c.last_error}</p>}
        </div>
        {can("integrations.update") && <Switch checked={c.enabled} aria-label={`Enable ${c.name}`} disabled={toggle.isPending} onCheckedChange={(v) => toggle.mutate(Boolean(v))} />}
      </div>
      {can("integrations.update") && (
        <div className="mt-2 flex flex-wrap gap-1.5">
          <Button size="sm" variant="outline" onClick={() => test.mutate()} disabled={test.isPending} data-testid={`test-${c.name}`}>
            {test.isPending ? <Loader2 className="size-3.5 animate-spin" /> : <Send className="size-3.5" />} Send test
          </Button>
          <Button size="sm" variant="outline" onClick={() => setEditing(true)} data-testid={`edit-${c.name}`}><Lock className="size-3.5" /> Edit</Button>
          {can("integrations.delete") && <Button size="sm" variant="ghost" onClick={() => setRemoving(true)} aria-label={`Delete ${c.name}`}><Trash2 className="size-3.5" /></Button>}
        </div>
      )}
      {editing && <ChannelDialog kind={c.kind} channel={c} events={events} onClose={() => setEditing(false)} />}
      {removing && <DeleteDialog c={c} onClose={() => setRemoving(false)} />}
    </div>
  )
}

function DeleteDialog({ c, onClose }: { c: Channel; onClose: () => void }) {
  const qc = useQueryClient()
  const [typed, setTyped] = useState("")
  const del = useMutation({
    mutationFn: () => api(`/notifications/channels/${c.id}?confirm_name=${encodeURIComponent(typed.trim())}`, { method: "DELETE" }),
    onSuccess: () => { toast.success("Channel deleted"); void qc.invalidateQueries({ queryKey: ["notifications"] }); onClose() },
    onError: (e) => toast.error(errorLines(e).join("; ")),
  })
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>Delete {c.name}?</DialogTitle>
          <DialogDescription>Queued notifications for this channel are dropped. Type <b className="font-mono text-foreground">{c.name}</b> to confirm.</DialogDescription>
        </DialogHeader>
        <Input autoFocus aria-label="Channel name" className="font-mono" value={typed} onChange={(e) => setTyped(e.target.value)} />
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>Cancel</Button>
          <Button variant="destructive" disabled={typed.trim() !== c.name || del.isPending} onClick={() => del.mutate()}>Delete</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

type Step = "confirm" | "name" | "edit"

/** Create, or edit behind the lock (Yes/No, retype the name). The server checks the name too. */
function ChannelDialog({ kind, channel, events, onClose }: { kind: Kind; channel?: Channel; events: Overview["events"]; onClose: () => void }) {
  const qc = useQueryClient()
  const meta = KINDS.find((k) => k.kind === kind)!
  const [step, setStep] = useState<Step>(channel ? "confirm" : "edit")
  const [typed, setTyped] = useState("")
  const cfg = channel?.config ?? {}
  const [name, setName] = useState(channel?.name ?? `${meta.name}`)
  const [chatIds, setChatIds] = useState(((cfg.chat_ids as string[]) ?? []).join(", "))
  const [smtpHost, setSmtpHost] = useState(String(cfg.smtp_host ?? ""))
  const [smtpPort, setSmtpPort] = useState(String(cfg.smtp_port ?? "587"))
  const [from, setFrom] = useState(String(cfg.from_address ?? ""))
  const [to, setTo] = useState(((cfg.to as string[]) ?? []).join(", "))
  const [user, setUser] = useState(String(cfg.username ?? ""))
  const [secret, setSecret] = useState("")
  const [rules, setRules] = useState<Rules>(channel?.rules ?? { events: events.map((e) => e.key), min_severity: "high" })
  const [errors, setErrors] = useState<string[] | null>(null)

  const save = useMutation({
    mutationFn: () => {
      const config: Record<string, unknown> =
        kind === "telegram" ? { chat_ids: chatIds }
        : kind === "email" ? { smtp_host: smtpHost.trim(), smtp_port: Number(smtpPort), from_address: from.trim(), to, username: user.trim() || null }
        : {}
      const body: Record<string, unknown> = { config, rules }
      if (secret.trim()) body.secret = secret.trim()
      if (!channel) return api("/notifications/channels", { method: "POST", body: { kind, name: name.trim(), ...body } })
      if (name.trim() !== channel.name) body.name = name.trim()
      return api(`/notifications/channels/${channel.id}`, { method: "PATCH", body: { ...body, confirm_name: typed.trim() } })
    },
    onSuccess: () => {
      toast.success(channel ? "Channel saved" : `${meta.name} connected. Use “Send test” to check delivery.`)
      void qc.invalidateQueries({ queryKey: ["notifications"] })
      onClose()
    },
    onError: (e) => setErrors(errorLines(e)),
  })
  const matches = channel && typed.trim() === channel.name
  const toggleEvent = (k: string) => setRules((r) => ({ ...r, events: r.events.includes(k) ? r.events.filter((x) => x !== k) : [...r.events, k] }))

  return (
    <Dialog open onOpenChange={(o) => !o && !save.isPending && onClose()}>
      <DialogContent className={step === "edit" ? "max-h-[88vh] overflow-y-auto sm:max-w-xl" : "sm:max-w-md"}>
        {step === "confirm" && channel && (
          <>
            <DialogHeader>
              <span className="mb-1 flex size-10 items-center justify-center rounded-full border bg-sev-medium/10 text-sev-medium"><Lock className="size-5" /></span>
              <DialogTitle>Unlock configuration of {channel.name}?</DialogTitle>
              <DialogDescription>This channel is locked to prevent accidental changes. A wrong address or webhook means the SOC stops receiving notifications. Every change is recorded in the audit log (secrets excluded).</DialogDescription>
            </DialogHeader>
            <DialogFooter>
              <Button variant="outline" onClick={onClose}>No, keep it locked</Button>
              <Button onClick={() => setStep("name")}>Yes, continue</Button>
            </DialogFooter>
          </>
        )}
        {step === "name" && channel && (
          <form onSubmit={(e: FormEvent) => { e.preventDefault(); if (matches) setStep("edit") }} className="contents">
            <DialogHeader>
              <DialogTitle>Confirm with the channel name</DialogTitle>
              <DialogDescription>Type <b className="font-mono text-foreground">{channel.name}</b> to unlock editing.</DialogDescription>
            </DialogHeader>
            <Input autoFocus aria-label="Channel name" autoComplete="off" spellCheck={false} className="font-mono" value={typed} onChange={(e) => setTyped(e.target.value)} placeholder={channel.name} />
            {typed && !matches && <p className="text-[11px] text-sev-high">The name does not match (it is case-sensitive).</p>}
            <DialogFooter>
              <Button type="button" variant="outline" onClick={onClose}>Cancel</Button>
              <Button type="submit" disabled={!matches}><LockOpen className="size-3.5" /> Unlock</Button>
            </DialogFooter>
          </form>
        )}
        {step === "edit" && (
          <form onSubmit={(e: FormEvent) => { e.preventDefault(); setErrors(null); save.mutate() }} className="contents">
            <DialogHeader>
              <DialogTitle className="flex items-center gap-2"><KindIcon kind={kind} size={22} /> {channel ? `Edit ${channel.name}` : `Connect ${meta.name}`}</DialogTitle>
              <DialogDescription>{meta.blurb}</DialogDescription>
            </DialogHeader>
            <Field id="ch-name" label="Channel name"><Input id="ch-name" required minLength={2} value={name} onChange={(e) => setName(e.target.value)} /></Field>
            {kind === "telegram" && (
              <Field id="ch-chats" label="Chat ids or @channel names" hint="A group id looks like -1001234567890. Add the bot to the group first. The bot token is set on the “Telegram bot & commands” tab.">
                <Input id="ch-chats" required value={chatIds} onChange={(e) => setChatIds(e.target.value)} placeholder="-1001234567890, @soc_alerts" />
              </Field>
            )}
            {kind === "email" && (
              <div className="grid gap-3 sm:grid-cols-[1fr_7rem]">
                <Field id="ch-host" label="SMTP server"><Input id="ch-host" required value={smtpHost} onChange={(e) => setSmtpHost(e.target.value)} placeholder="smtp.example.com" /></Field>
                <Field id="ch-port" label="Port" hint="465 TLS, 587 STARTTLS">
                  <select id="ch-port" className="h-9 w-full rounded-md border bg-background px-2 text-sm" value={smtpPort} onChange={(e) => setSmtpPort(e.target.value)}>
                    {["587", "465", "25", "2525"].map((p) => <option key={p}>{p}</option>)}
                  </select>
                </Field>
                <Field id="ch-from" label="From address"><Input id="ch-from" type="email" required value={from} onChange={(e) => setFrom(e.target.value)} placeholder="vexora@example.com" /></Field>
                <div />
                <div className="sm:col-span-2"><Field id="ch-to" label="Recipients" hint="Separate addresses with commas."><Input id="ch-to" required value={to} onChange={(e) => setTo(e.target.value)} placeholder="soc@example.com, ciso@example.com" /></Field></div>
                <Field id="ch-user" label="SMTP username (optional)"><Input id="ch-user" autoComplete="off" value={user} onChange={(e) => setUser(e.target.value)} /></Field>
                <div />
                <div className="sm:col-span-2">
                  <Field id="ch-secret" label="SMTP password" hint={channel?.has_secret ? "Stored encrypted. Leave blank to keep the current one." : "Stored encrypted and never shown again."}>
                    <Input id="ch-secret" type="password" autoComplete="new-password" value={secret} onChange={(e) => setSecret(e.target.value)} />
                  </Field>
                </div>
              </div>
            )}
            {(kind === "slack" || kind === "discord") && (
              <Field id="ch-secret" label="Webhook URL"
                hint={`${kind === "slack" ? "Slack → Apps → Incoming Webhooks; must start with https://hooks.slack.com/services/" : "Channel settings → Integrations → Webhooks; must start with https://discord.com/api/webhooks/"}. Stored encrypted${channel?.has_secret ? "; leave blank to keep the current one" : ""}.`}>
                <Input id="ch-secret" type="password" autoComplete="off" required={!channel?.has_secret} value={secret} onChange={(e) => setSecret(e.target.value)} />
              </Field>
            )}
            <fieldset className="rounded-lg border p-3">
              <legend className="px-1 text-xs font-medium">What to send</legend>
              <div className="space-y-2">
                {events.map((e) => (
                  <label key={e.key} className="flex cursor-pointer items-start gap-2 text-xs">
                    <input type="checkbox" className="mt-0.5" checked={rules.events.includes(e.key)} onChange={() => toggleEvent(e.key)} />
                    <span><span className="font-medium">{e.label}</span><span className="block text-[11px] text-muted-foreground">{EVENT_HINT[e.key]}</span></span>
                  </label>
                ))}
              </div>
              <p className="mb-1.5 mt-3 text-xs font-medium">Minimum severity</p>
              <div className="flex flex-wrap gap-1.5" role="radiogroup" aria-label="Minimum severity">
                {SEVERITY_CHOICES.map(([k, l]) => (
                  <button key={k} type="button" role="radio" aria-checked={rules.min_severity === k} onClick={() => setRules((r) => ({ ...r, min_severity: k }))}
                    className={cn("rounded-full border px-2.5 py-1 text-[11px]", rules.min_severity === k ? "border-primary bg-primary/10 text-foreground" : "text-muted-foreground hover:bg-muted")}>{l}</button>
                ))}
              </div>
              <p className="mt-2 text-[11px] text-subtle">Messages include the verdict and confidence, the AI’s reasoning with evidence, the summary, key findings, recommended next steps and a link to VEXORA.</p>
            </fieldset>
            <FormError lines={errors} />
            <DialogFooter>
              <Button type="button" variant="outline" onClick={onClose} disabled={save.isPending}>Cancel</Button>
              <Button type="submit" disabled={save.isPending || rules.events.length === 0}>{save.isPending && <Loader2 className="size-4 animate-spin" />} {channel ? "Save changes" : "Connect"}</Button>
            </DialogFooter>
          </form>
        )}
      </DialogContent>
    </Dialog>
  )
}

function StatusCell({ d }: { d: Delivery }): ReactNode {
  if (d.status === "sent") return <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400"><CheckCircle2 className="size-3.5" /> Sent</span>
  if (d.status === "failed") return <span className="inline-flex items-center gap-1 text-sev-high" title={d.error ?? undefined}><XCircle className="size-3.5" /> Failed</span>
  return <span className="inline-flex items-center gap-1 text-muted-foreground" title={d.error ?? undefined}><Loader2 className="size-3.5" /> Queued{d.attempts ? ` · retry ${d.attempts}` : ""}</span>
}

function HistoryTab() {
  const q = useQuery({ queryKey: ["notification-deliveries"], queryFn: () => api<Delivery[]>("/notifications/deliveries?limit=100"), refetchInterval: 15_000 })
  if (q.isPending) return <LoadingState />
  if (q.isError) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />
  if (!q.data.length) return <div className="rounded-xl border bg-card"><EmptyState title="No notifications yet">Notifications appear here once a channel is connected and a matching event happens.</EmptyState></div>
  return (
    <div className="overflow-x-auto rounded-xl border bg-card">
      <table className="w-full text-xs" data-testid="delivery-history">
        <thead className="border-b text-left text-subtle">
          <tr>{["Time", "Channel", "Event", "Severity", "Title", "Status"].map((h) => <th key={h} className="px-3 py-2 font-normal">{h}</th>)}</tr>
        </thead>
        <tbody>
          {q.data.map((d) => (
            <tr key={d.id} className="border-b last:border-0">
              <td className="whitespace-nowrap px-3 py-2 text-muted-foreground">{formatRelative(d.created_at)}</td>
              <td className="whitespace-nowrap px-3 py-2"><span className="inline-flex items-center gap-1.5"><KindIcon kind={d.kind} size={16} />{d.channel}</span></td>
              <td className="whitespace-nowrap px-3 py-2">{d.event.replace("_", " ")}</td>
              <td className="px-3 py-2 capitalize">{d.severity}</td>
              <td className="max-w-[28rem] truncate px-3 py-2" title={d.title}>{d.title}</td>
              <td className="whitespace-nowrap px-3 py-2"><StatusCell d={d} /></td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
