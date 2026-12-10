"use client"

import { ChevronRight } from "lucide-react"

import { VendorLogo } from "@/components/integrations/vendor-logo"
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import type { VendorSpec } from "@/lib/integrations"

/** First step of connecting a vendor that offers several connection methods. */
export function ConnectMethodDialog({ specs, onPick, onOpenChange }: {
  specs: VendorSpec[]
  onPick: (spec: VendorSpec) => void
  onOpenChange: (open: boolean) => void
}) {
  const v = specs[0]
  return (
    <Dialog open onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2"><VendorLogo vendor={v.vendor} size={24} /> Connect {v.label}</DialogTitle>
          <DialogDescription>Choose how VEXORA connects to the device. You can add another connection later.</DialogDescription>
        </DialogHeader>
        <ul className="flex flex-col gap-2" data-testid="connect-methods">
          {specs.map((s) => (
            <li key={s.product}>
              <button type="button" onClick={() => onPick(s)}
                className="group flex w-full items-start gap-3 rounded-lg border p-3 text-left transition-colors hover:border-primary/60 hover:bg-muted/50 focus-visible:outline-2 focus-visible:outline-primary">
                <div className="min-w-0 flex-1">
                  <p className="text-[13.5px] font-medium">{s.method || s.label}</p>
                  {s.method_note && <p className="mt-1 text-xs leading-relaxed text-muted-foreground">{s.method_note}</p>}
                </div>
                <ChevronRight className="mt-0.5 size-4 shrink-0 text-muted-foreground group-hover:text-foreground" aria-hidden />
              </button>
            </li>
          ))}
        </ul>
      </DialogContent>
    </Dialog>
  )
}
