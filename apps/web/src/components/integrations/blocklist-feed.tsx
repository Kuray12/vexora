"use client"

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Copy, KeyRound, Loader2 } from "lucide-react"
import { useState } from "react"
import { toast } from "sonner"

import { ConfirmDialog } from "@/components/common/confirm-dialog"
import { Button } from "@/components/ui/button"
import { Panel } from "@/components/ui/panel"
import { ErrorState, LoadingState } from "@/components/ui/states"
import { api } from "@/lib/api"
import { formatDateTime, formatRelative } from "@/lib/format"
import { toastError } from "@/lib/hooks"
import type { FeedCredentials, FeedInfo } from "@/lib/integrations"

function CopyValue({ label, value, testId }: { label: string; value: string; testId?: string }) {
  return (
    <div className="flex min-w-0 items-center gap-1">
      <code className="min-w-0 truncate rounded bg-muted px-1.5 py-0.5 font-mono text-[11.5px]" data-testid={testId}>{value}</code>
      <Button variant="ghost" size="icon-sm" aria-label={`Copy ${label}`}
        onClick={() => navigator.clipboard?.writeText(value).then(() => toast.success(`${label} copied`))}>
        <Copy className="size-3.5" />
      </Button>
    </div>
  )
}

/** Blocklist feed of a syslog-connected firewall: URL, credentials, pulls and entries. */
export function BlocklistFeedPanel({ connectorId, manage }: { connectorId: string; manage: boolean }) {
  const qc = useQueryClient()
  const key = ["connectors", connectorId, "feed"]
  const q = useQuery({ queryKey: key, queryFn: () => api<FeedInfo>(`/integrations/connectors/${connectorId}/feed`), refetchInterval: 15_000 })
  const [secret, setSecret] = useState<string | null>(null)
  const [confirm, setConfirm] = useState(false)
  const gen = useMutation({
    mutationFn: () => api<FeedCredentials>(`/integrations/connectors/${connectorId}/feed-token`, { method: "POST" }),
    onSuccess: (r) => { setSecret(r.token); void qc.invalidateQueries({ queryKey: key }) },
    onError: (e) => toastError(e),
  })

  if (q.isPending) return <Panel title="Blocklist feed"><LoadingState /></Panel>
  if (q.isError) return <Panel title="Blocklist feed"><ErrorState error={q.error} onRetry={() => void q.refetch()} /></Panel>
  const f = q.data
  if (!f.enabled) {
    return (
      <Panel title="Blocklist feed">
        <p className="text-xs text-muted-foreground">Response actions are off for this connector (alerts only). Set &quot;Response actions&quot; to Blocklist feed in the connector settings to block IPs through a feed.</p>
      </Panel>
    )
  }
  return (
    <Panel title="Blocklist feed" description="The firewall pulls this list; blocks take effect at its next pull.">
      <dl className="grid grid-cols-[auto_1fr] items-center gap-x-4 gap-y-2 text-xs" data-testid="blocklist-feed">
        <dt className="text-muted-foreground">URL</dt><dd><CopyValue label="Feed URL" value={f.url} testId="feed-url" /></dd>
        <dt className="text-muted-foreground">Username</dt><dd><CopyValue label="Username" value={f.username} /></dd>
        <dt className="text-muted-foreground">Password</dt>
        <dd>
          {secret ? (
            <div className="flex flex-col gap-1">
              <CopyValue label="Password" value={secret} testId="feed-token" />
              <span className="text-[11px] text-sev-medium">Shown only now. Enter it on the firewall, then close this page.</span>
            </div>
          ) : f.has_token ? <span>set {f.token_created_at && <span className="text-muted-foreground">· {formatRelative(f.token_created_at)}</span>}</span>
            : <span className="text-sev-medium">not generated yet</span>}
        </dd>
        <dt className="text-muted-foreground">Last pull</dt>
        <dd>{f.last_pull_at ? <span title={formatDateTime(f.last_pull_at)}>{formatRelative(f.last_pull_at)} from {f.last_pull_ip ?? "?"} · {f.pulls} pulls</span> : <span className="text-muted-foreground">never: configure the firewall with the URL and credentials</span>}</dd>
        <dt className="text-muted-foreground">Entries</dt>
        <dd>{f.entries.length === 0 ? <span className="text-muted-foreground">empty (approved &quot;Block IP&quot; actions appear here)</span> : (
          <span className="flex flex-wrap gap-1">{f.entries.map((e) => <code key={e.value} title={`added ${formatDateTime(e.added_at)}`} className="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px]">{e.value}</code>)}</span>
        )}</dd>
      </dl>
      {manage && (
        <Button className="mt-3" size="sm" variant="outline" disabled={gen.isPending}
          onClick={() => (f.has_token ? setConfirm(true) : gen.mutate())}>
          {gen.isPending ? <Loader2 className="size-3.5 animate-spin" /> : <KeyRound className="size-3.5" />}
          {f.has_token ? "Replace password" : "Generate credentials"}
        </Button>
      )}
      <ConfirmDialog open={confirm} onOpenChange={setConfirm} destructive title="Replace the feed password?"
        description="The current password stops working immediately; the firewall cannot pull the feed until you enter the new one."
        confirmLabel="Replace" onConfirm={async () => { await gen.mutateAsync() }} />
    </Panel>
  )
}
