"use client"

import { Copy, TriangleAlert } from "lucide-react"
import { toast } from "sonner"

import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"

/** Shows a one-time secret (temporary password). It is never stored client-side. */
export function SecretDialog({
  secret,
  title,
  subject,
  onClose,
}: {
  secret: string | null
  title: string
  subject: string
  onClose: () => void
}) {
  return (
    <Dialog open={secret !== null} onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          <DialogDescription>
            Temporary password for <span className="font-medium text-foreground">{subject}</span>. The user must
            change it at first sign-in.
          </DialogDescription>
        </DialogHeader>
        <div className="flex items-center gap-2">
          <code data-testid="temporary-password"
            className="flex-1 rounded-md border bg-muted px-3 py-2 font-mono text-sm tracking-wide break-all select-all">
            {secret}
          </code>
          <Button variant="outline" size="icon" aria-label="Copy password"
            onClick={() => secret && navigator.clipboard?.writeText(secret).then(() => toast.success("Copied"))}>
            <Copy className="size-4" />
          </Button>
        </div>
        <div className="flex gap-2 rounded-md border border-sev-medium/30 bg-sev-medium/10 px-3 py-2 text-xs text-sev-medium">
          <TriangleAlert className="mt-px size-3.5 shrink-0" aria-hidden />
          <p>This password is shown only once and is not stored in readable form. Deliver it over a secure channel.</p>
        </div>
        <DialogFooter>
          <Button onClick={onClose}>Done</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
