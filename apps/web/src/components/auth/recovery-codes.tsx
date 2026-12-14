"use client"

import { Copy, Download, KeyRound } from "lucide-react"
import { toast } from "sonner"

import { Button } from "@/components/ui/button"

/** Shows freshly issued MFA recovery codes. They are never shown again after this. */
export function RecoveryCodesList({ codes, onDone, doneLabel = "I have saved these codes" }: {
  codes: string[]
  onDone?: () => void
  doneLabel?: string
}) {
  const text = codes.join("\n")
  function download() {
    const url = URL.createObjectURL(new Blob([`VEXORA MFA recovery codes\n\n${text}\n`], { type: "text/plain" }))
    const a = document.createElement("a")
    a.href = url
    a.download = "vexora-recovery-codes.txt"
    a.click()
    URL.revokeObjectURL(url)
  }
  return (
    <div className="flex flex-col gap-3" data-testid="recovery-codes">
      <div className="flex gap-2 rounded-md border border-sev-medium/30 bg-sev-medium/10 px-3 py-2 text-xs leading-relaxed">
        <KeyRound className="mt-0.5 size-3.5 shrink-0" aria-hidden />
        <p>
          Save these recovery codes somewhere safe (a password manager). Each one signs you in once
          if you lose your authenticator. <strong>They are shown only now.</strong>
        </p>
      </div>
      <ul className="grid grid-cols-2 gap-x-6 gap-y-1 rounded-md border bg-muted/50 px-4 py-3 font-mono text-[13px] tracking-wide">
        {codes.map((c) => <li key={c}>{c}</li>)}
      </ul>
      <div className="flex flex-wrap gap-2">
        <Button type="button" variant="outline" size="sm"
          onClick={() => navigator.clipboard?.writeText(text).then(() => toast.success("Recovery codes copied"))}>
          <Copy className="size-3.5" /> Copy
        </Button>
        <Button type="button" variant="outline" size="sm" onClick={download}>
          <Download className="size-3.5" /> Download
        </Button>
        {onDone && <Button type="button" size="sm" className="ml-auto" onClick={onDone}>{doneLabel}</Button>}
      </div>
    </div>
  )
}
