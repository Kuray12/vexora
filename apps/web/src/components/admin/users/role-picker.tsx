"use client"

import { useQuery } from "@tanstack/react-query"
import { ShieldAlert } from "lucide-react"

import { Checkbox } from "@/components/ui/checkbox"
import { Label } from "@/components/ui/label"
import { LoadingState } from "@/components/ui/states"
import { api } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import type { Permission, Role } from "@/lib/types"

export function useRoles() {
  return useQuery({ queryKey: ["roles"], queryFn: () => api<Role[]>("/roles") })
}

export function usePermissions() {
  return useQuery({ queryKey: ["permissions"], queryFn: () => api<Permission[]>("/permissions"), staleTime: 300_000 })
}

/**
 * Role checkbox list. Roles carrying privileged permissions the current user
 * does not hold are shown but disabled, mirroring the backend grant ceiling
 * (the backend enforces it regardless).
 */
export function RolePicker({ value, onChange, disabled }: {
  value: string[]
  onChange: (ids: string[]) => void
  disabled?: boolean
}) {
  const roles = useRoles()
  const perms = usePermissions()
  const { permissions: mine } = useAuth()

  if (roles.isPending || perms.isPending) return <LoadingState label="Loading roles…" className="py-4" />
  if (roles.isError || perms.isError) return <p className="text-xs text-destructive">Roles could not be loaded.</p>

  const privileged = new Set(perms.data.filter((p) => p.privileged).map((p) => p.code))
  const selected = new Set(value)

  return (
    <fieldset className="flex flex-col gap-1.5" disabled={disabled}>
      <legend className="mb-1.5 text-xs font-medium text-muted-foreground">Roles</legend>
      <div className="grid max-h-64 gap-px overflow-y-auto rounded-md border bg-border sm:grid-cols-2">
        {roles.data.filter((r) => r.is_active || selected.has(r.id)).map((r) => {
          const missing = r.permissions.filter((p) => privileged.has(p) && !mine.has(p))
          const blocked = missing.length > 0 && !selected.has(r.id)
          const id = `role-${r.id}`
          return (
            <div key={r.id} className="flex items-start gap-2 bg-card px-3 py-2">
              <Checkbox
                id={id}
                checked={selected.has(r.id)}
                disabled={blocked || disabled}
                onCheckedChange={(v) =>
                  onChange(v === true ? [...value, r.id] : value.filter((x) => x !== r.id))
                }
                className="mt-0.5"
              />
              <Label htmlFor={id} className="flex min-w-0 flex-col items-start gap-0.5 font-normal">
                <span className="text-[13px]">{r.name}</span>
                {blocked ? (
                  <span className="flex items-center gap-1 text-[11px] text-subtle"
                    title={`Requires: ${missing.join(", ")}`}>
                    <ShieldAlert className="size-3" /> Requires privileges you do not hold
                  </span>
                ) : (
                  <span className="line-clamp-1 text-[11px] text-muted-foreground">{r.description || r.key}</span>
                )}
              </Label>
            </div>
          )
        })}
      </div>
    </fieldset>
  )
}
