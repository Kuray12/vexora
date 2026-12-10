"use client"

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Fragment, useState } from "react"
import { Copy, Loader2, Unlink } from "lucide-react"
import { toast } from "sonner"

import { VendorLogo } from "@/components/integrations/vendor-logo"
import { PageHeader } from "@/components/layout/page-header"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { ErrorState, LoadingState } from "@/components/ui/states"
import { Switch } from "@/components/ui/switch"
import { api, errorLines } from "@/lib/api"
import { formatRelative } from "@/lib/format"

interface Bot { configured: boolean; enabled: boolean; bot_username: string | null; can_manage: boolean; links: { chat: string; mine: boolean; user_id?: string; telegram: string | null; linked_at: string | null }[] }
interface Code { code: string; expires_at: string; bot_username: string | null }

const COMMANDS: [string, string][] = [
  ["/status", "alerts in the last 24 h and open incidents"],
  ["/alerts", "latest unresolved high and critical alerts"],
  ["/incidents", "open incidents"],
  ["/case INV-0012", "case detail: AI verdict, reasoning, findings and next steps"],
  ["/incident INC-0003", "incident detail and summary"],
  ["/ask <question>", "ask the SOC agent; runs as you and uses AI"],
  ["/unlink", "disconnect the chat"],
]

export function TelegramView() {
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ["telegram-bot"], queryFn: () => api<Bot>("/telegram-bot") })
  const [code, setCode] = useState<Code | null>(null)
  const make = useMutation({
    mutationFn: () => api<Code>("/telegram-bot/link-code", { method: "POST" }),
    onSuccess: setCode,
    onError: (e) => toast.error(errorLines(e).join("; ")),
  })
  const unlink = useMutation({
    mutationFn: (chat: string) => api(`/telegram-bot/links/${encodeURIComponent(chat)}`, { method: "DELETE" }),
    onSuccess: () => { toast.success("Chat unlinked"); void qc.invalidateQueries({ queryKey: ["telegram-bot"] }) },
  })
  return (
    <>
      <PageHeader title="Telegram bot"
        description="Ask VEXORA from Telegram: status, alerts, incidents and the SOC agent. The bot polls Telegram (no inbound port), answers only private chats linked to a VEXORA account, and uses that account's permissions. It is read-only: approvals and response actions stay in VEXORA." />
      {q.isPending ? <LoadingState /> : q.isError ? <ErrorState error={q.error} onRetry={() => void q.refetch()} /> : (
        <div className="grid max-w-3xl gap-4">
          {q.data.can_manage && <Config bot={q.data} />}
          <section className="rounded-lg border bg-card p-4">
            <div className="flex items-center gap-3"><VendorLogo vendor="telegram" size={28} />
              <div><h2 className="text-sm font-medium">Link your Telegram</h2>
                <p className="text-xs text-muted-foreground">{q.data.enabled ? <>Open {q.data.bot_username ? <b>@{q.data.bot_username}</b> : "the bot"} in a private chat and send the code below.</> : "The bot is not enabled yet."}</p></div></div>
            {q.data.enabled && (
              <div className="mt-3 flex flex-wrap items-center gap-3">
                <Button size="sm" variant="outline" onClick={() => make.mutate()} disabled={make.isPending}>{make.isPending && <Loader2 className="size-3.5 animate-spin" />} Create link code</Button>
                {code && <>
                  <code className="rounded bg-muted px-2 py-1 font-mono text-sm" data-testid="link-command">/link {code.code}</code>
                  <button type="button" aria-label="Copy command" onClick={() => { void navigator.clipboard.writeText(`/link ${code.code}`); toast.success("Copied") }}><Copy className="size-3.5 text-muted-foreground" /></button>
                  <span className="text-[11px] text-subtle">valid {formatRelative(code.expires_at)}, single use</span>
                </>}
              </div>
            )}
            <table className="mt-4 w-full text-xs">
              <thead className="text-left text-subtle"><tr><th className="font-normal">Chat</th><th className="font-normal">Telegram user</th>{q.data.can_manage && <th className="font-normal">VEXORA user</th>}<th className="font-normal">Linked</th><th /></tr></thead>
              <tbody>{q.data.links.length === 0 ? <tr><td colSpan={5} className="py-2 text-muted-foreground">No linked chats.</td></tr> : q.data.links.map((l) => (
                <tr key={l.chat} className="border-t"><td className="py-1.5 font-mono">{l.chat}</td><td>{l.telegram ? `@${l.telegram}` : "—"}</td>
                  {q.data.can_manage && <td className="font-mono text-[11px] text-muted-foreground">{l.mine ? "you" : l.user_id?.slice(0, 8)}</td>}
                  <td className="text-muted-foreground">{l.linked_at ? formatRelative(l.linked_at) : "—"}</td>
                  <td className="text-right"><Button size="sm" variant="ghost" onClick={() => unlink.mutate(l.chat)} aria-label={`Unlink ${l.chat}`}><Unlink className="size-3.5" /></Button></td></tr>
              ))}</tbody>
            </table>
          </section>
          <section className="rounded-lg border bg-card p-4">
            <h2 className="text-sm font-medium">Commands</h2>
            <dl className="mt-2 grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1 text-xs">
              {COMMANDS.map(([c, d]) => <Fragment key={c}><dt className="font-mono">{c}</dt><dd className="text-muted-foreground">{d}</dd></Fragment>)}
            </dl>
          </section>
        </div>
      )}
    </>
  )
}

function Config({ bot }: { bot: Bot }) {
  const qc = useQueryClient()
  const [token, setToken] = useState("")
  const [enabled, setEnabled] = useState(bot.enabled)
  const save = useMutation({
    mutationFn: () => api("/telegram-bot", { method: "PUT", body: { enabled, token: token.trim() || undefined } }),
    onSuccess: () => { setToken(""); toast.success("Telegram bot saved"); void qc.invalidateQueries({ queryKey: ["telegram-bot"] }) },
    onError: (e) => toast.error(errorLines(e).join("; ")),
  })
  return (
    <section className="rounded-lg border bg-card p-4" data-testid="telegram-config">
      <h2 className="text-sm font-medium">Bot (administrators)</h2>
      <p className="text-xs text-muted-foreground">Create a bot with @BotFather and paste its token here. It is verified with Telegram, stored encrypted and never shown again. A new token removes all existing chat links.</p>
      <div className="mt-3 grid gap-3 sm:grid-cols-[1fr_auto] sm:items-end">
        <div className="grid gap-1"><Label htmlFor="tg-token" className="text-xs">{bot.configured ? `Replace token (current bot: @${bot.bot_username ?? "?"})` : "Bot token"}</Label>
          <Input id="tg-token" type="password" autoComplete="off" className="h-8 font-mono text-xs" value={token} onChange={(e) => setToken(e.target.value)} placeholder="123456789:AA…" /></div>
        <label className="flex items-center gap-2 text-xs"><Switch checked={enabled} onCheckedChange={setEnabled} /> Enabled</label>
      </div>
      <Button size="sm" className="mt-3" disabled={save.isPending || (!token.trim() && enabled === bot.enabled)} onClick={() => save.mutate()}>{save.isPending && <Loader2 className="size-3.5 animate-spin" />} Save</Button>
    </section>
  )
}
