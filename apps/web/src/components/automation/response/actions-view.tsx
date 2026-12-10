"use client"

import { useQuery } from "@tanstack/react-query"
import { Plus } from "lucide-react"
import { useState } from "react"

import { PageHeader } from "@/components/layout/page-header"
import { ActionDialog, ActionRows, RequestActionDialog } from "@/components/automation/response/response-ui"
import { Button } from "@/components/ui/button"
import { EmptyState, ErrorState, LoadingState } from "@/components/ui/states"
import { api } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import type { ResponseAction } from "@/lib/response"
import type { Page } from "@/lib/types"

const FILTERS = [
  { label: "All", value: [] as string[] },
  { label: "Awaiting approval", value: ["requested"] },
  { label: "Ready to execute", value: ["approved"] },
  { label: "Done", value: ["succeeded"] },
  { label: "Failed", value: ["failed"] },
  { label: "Closed", value: ["rejected", "cancelled"] },
]

function ActionList({ awaitingMe }: { awaitingMe: boolean }) {
  const { can } = useAuth()
  const [filter, setFilter] = useState(0)
  const [open, setOpen] = useState<string | null>(null)
  const [creating, setCreating] = useState(false)
  const status = awaitingMe ? [] : FILTERS[filter].value
  const q = useQuery({
    queryKey: ["response", "actions", awaitingMe, status],
    queryFn: () => api<Page<ResponseAction>>("/response/actions", { query: { status, awaiting_me: awaitingMe || undefined, page_size: 100 } }),
    refetchInterval: 15_000,
  })
  return (
    <>
      <PageHeader
        title={awaitingMe ? "Approvals" : "Response Actions"}
        description={awaitingMe
          ? "Actions waiting for you: approve or reject what others requested, or execute what has been approved. An approval is bound to the exact request shown."
          : "Containment and blocking actions on your EDR and firewalls. Every action is requested, approved by a second person against its exact payload, then executed, and every step is audited."}
        actions={!awaitingMe && can("response.request") && <Button onClick={() => setCreating(true)}><Plus className="size-4" /> Request action</Button>}
      />
      {!awaitingMe && (
        <div className="mb-3 flex flex-wrap gap-1" role="group" aria-label="Status filter">
          {FILTERS.map((f, i) => (
            <button key={f.label} type="button" aria-pressed={filter === i} onClick={() => setFilter(i)}
              className={filter === i ? "rounded-md bg-secondary px-2 py-1 text-xs" : "rounded-md px-2 py-1 text-xs text-muted-foreground hover:bg-muted"}>{f.label}</button>
          ))}
        </div>
      )}
      <div className="rounded-lg border bg-card" data-testid="action-list">
        {q.isPending ? <LoadingState /> : q.isError ? <ErrorState error={q.error} /> : q.data.items.length === 0
          ? <EmptyState title={awaitingMe ? "Nothing waiting for you" : "No actions yet"}>{awaitingMe ? "New requests from analysts and playbooks appear here." : "Request one here, from an alert, or enable a playbook."}</EmptyState>
          : <ActionRows items={q.data.items} onOpen={setOpen} />}
      </div>
      {open && <ActionDialog id={open} onClose={() => setOpen(null)} />}
      {creating && <RequestActionDialog onClose={() => setCreating(false)} />}
    </>
  )
}

export function ActionsView() {
  return <ActionList awaitingMe={false} />
}

export function ApprovalsView() {
  return <ActionList awaitingMe />
}
