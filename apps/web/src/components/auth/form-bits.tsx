import { AlertCircle } from "lucide-react"
import type { ReactNode } from "react"

import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { cn } from "@/lib/utils"

export function Field({
  id,
  label,
  hint,
  children,
  className,
}: {
  id: string
  label: ReactNode
  hint?: ReactNode
  children: ReactNode
  className?: string
}) {
  return (
    <div className={cn("flex flex-col gap-1.5", className)}>
      <Label htmlFor={id} className="text-xs font-medium text-muted-foreground">{label}</Label>
      {children}
      {hint && <p className="text-[11px] leading-relaxed text-subtle">{hint}</p>}
    </div>
  )
}

export function FormError({ lines }: { lines: string[] | null }) {
  if (!lines || lines.length === 0) return null
  return (
    <div role="alert" className="flex gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive">
      <AlertCircle className="mt-px size-3.5 shrink-0" aria-hidden />
      <div className="space-y-0.5">
        {lines.map((l) => <p key={l}>{l}</p>)}
      </div>
    </div>
  )
}

export function CodeInput(props: React.ComponentProps<typeof Input>) {
  return (
    <Input
      inputMode="numeric"
      autoComplete="one-time-code"
      pattern="[0-9 ]*"
      maxLength={7}
      placeholder="123 456"
      className="h-10 text-center font-mono text-lg tracking-[0.3em]"
      {...props}
    />
  )
}
