"use client"

import { Checkbox } from "@/components/ui/checkbox"
import { Badge } from "@/components/ui/badge"
import { useAuth } from "@/lib/auth"
import type { Permission } from "@/lib/types"
import { cn } from "@/lib/utils"

/**
 * Permission matrix grouped by category. Privileged permissions the current
 * user does not hold cannot be granted (grant ceiling, also enforced server-side).
 */
export function PermissionEditor({
  catalogue,
  value,
  onChange,
  editable,
}: {
  catalogue: Permission[]
  value: ReadonlySet<string>
  onChange?: (next: Set<string>) => void
  editable: boolean
}) {
  const { permissions: mine } = useAuth()
  const groups = new Map<string, Permission[]>()
  for (const p of catalogue) groups.set(p.category, [...(groups.get(p.category) ?? []), p])

  const toggle = (code: string, on: boolean) => {
    const next = new Set(value)
    if (on) next.add(code)
    else next.delete(code)
    onChange?.(next)
  }

  return (
    <div className="divide-y rounded-md border">
      {[...groups.entries()].map(([category, perms]) => {
        const grantable = perms.filter((p) => !p.privileged || mine.has(p.code))
        const allOn = grantable.length > 0 && grantable.every((p) => value.has(p.code))
        return (
          <fieldset key={category} className="px-3 py-2.5">
            <div className="mb-1.5 flex items-center justify-between">
              <legend className="text-[11px] font-semibold uppercase tracking-[0.06em] text-subtle">{category}</legend>
              {editable && grantable.length > 1 && (
                <button type="button" className="text-[11px] text-primary hover:underline"
                  onClick={() => {
                    const next = new Set(value)
                    for (const p of grantable) {
                      if (allOn) next.delete(p.code)
                      else next.add(p.code)
                    }
                    onChange?.(next)
                  }}>
                  {allOn ? "Clear" : "Select all"}
                </button>
              )}
            </div>
            <div className="grid gap-x-6 gap-y-1 lg:grid-cols-2">
              {perms.map((p) => {
                const blocked = p.privileged && !mine.has(p.code)
                const id = `perm-${p.code}`
                return (
                  <label key={p.code} htmlFor={id}
                    className={cn("flex items-start gap-2 rounded-sm py-1", editable && !blocked && "cursor-pointer")}>
                    <Checkbox id={id} checked={value.has(p.code)} disabled={!editable || blocked}
                      onCheckedChange={(v) => toggle(p.code, v === true)} className="mt-0.5" />
                    <span className="min-w-0">
                      <span className="flex flex-wrap items-center gap-1.5">
                        <code className="font-mono text-[12px]">{p.code}</code>
                        {p.privileged && <Badge variant="warning">privileged</Badge>}
                        {p.enforced_from_phase > 1 && <Badge variant="planned">module in Phase {p.enforced_from_phase}</Badge>}
                      </span>
                      <span className="block text-[11px] text-muted-foreground">
                        {p.description}
                        {blocked && editable && " · you do not hold this privilege"}
                      </span>
                    </span>
                  </label>
                )
              })}
            </div>
          </fieldset>
        )
      })}
    </div>
  )
}
