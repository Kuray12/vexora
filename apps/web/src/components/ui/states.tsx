import { AlertTriangle, CircleDashed, Inbox, Loader2, Lock } from "lucide-react"
import type { ReactNode } from "react"

import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { ApiError } from "@/lib/api"
import { cn } from "@/lib/utils"

function Frame({ icon, title, children, className }: {
  icon: ReactNode
  title: ReactNode
  children?: ReactNode
  className?: string
}) {
  return (
    <div className={cn("flex flex-col items-center justify-center gap-2 px-6 py-10 text-center", className)}>
      <div className="flex size-9 items-center justify-center rounded-md border bg-muted text-muted-foreground">
        {icon}
      </div>
      <p className="text-sm font-medium">{title}</p>
      {children && <div className="max-w-md text-xs leading-relaxed text-muted-foreground">{children}</div>}
    </div>
  )
}

/** There is a data source, and it returned nothing. */
export function EmptyState({ title, children, className }: { title: string; children?: ReactNode; className?: string }) {
  return <Frame icon={<Inbox className="size-4" />} title={title} className={className}>{children}</Frame>
}

/** The capability does not exist yet — never rendered with sample data. */
export function UnavailableState({
  title,
  phase,
  reason,
  prerequisites,
  className,
}: {
  title: string
  phase?: number | null
  reason?: string | null
  prerequisites?: string[]
  className?: string
}) {
  return (
    <Frame icon={<CircleDashed className="size-4" />} title={title} className={className}>
      <div className="flex flex-col items-center gap-2">
        {phase ? <Badge variant="planned">Planned · Phase {phase}</Badge> : null}
        {reason && <p>{reason}</p>}
        {prerequisites && prerequisites.length > 0 && (
          <ul className="mt-1 space-y-0.5 text-left">
            {prerequisites.map((p) => (
              <li key={p} className="before:mr-1.5 before:content-['–']">{p}</li>
            ))}
          </ul>
        )}
      </div>
    </Frame>
  )
}

export function ErrorState({ error, onRetry, className }: { error: unknown; onRetry?: () => void; className?: string }) {
  const forbidden = error instanceof ApiError && error.status === 403
  const message = error instanceof ApiError ? error.message : "Unexpected error."
  const requestId = error instanceof ApiError ? error.requestId : undefined
  return (
    <Frame
      icon={forbidden ? <Lock className="size-4" /> : <AlertTriangle className="size-4 text-sev-high" />}
      title={forbidden ? "Access denied" : "Could not load data"}
      className={className}
    >
      <p>{message}</p>
      {requestId && <p className="mt-1 font-mono text-[11px] text-subtle">request {requestId}</p>}
      {onRetry && !forbidden && (
        <Button variant="outline" size="sm" className="mt-3" onClick={onRetry}>Retry</Button>
      )}
    </Frame>
  )
}

export function LoadingState({ label = "Loading…", className }: { label?: string; className?: string }) {
  return (
    <div className={cn("flex items-center justify-center gap-2 py-10 text-xs text-muted-foreground", className)}>
      <Loader2 className="size-4 animate-spin" aria-hidden />
      <span>{label}</span>
    </div>
  )
}
