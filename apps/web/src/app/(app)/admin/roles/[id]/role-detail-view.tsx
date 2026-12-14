"use client"

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import Link from "next/link"
import { useParams, useRouter } from "next/navigation"
import { ArrowLeft, Copy, Loader2, Lock, Trash2 } from "lucide-react"
import { useState } from "react"
import { toast } from "sonner"

import { Field } from "@/components/auth/form-bits"
import { ConfirmDialog } from "@/components/common/confirm-dialog"
import { PageHeader } from "@/components/layout/page-header"
import { PermissionEditor } from "@/components/admin/roles/permission-editor"
import { usePermissions } from "@/components/admin/users/role-picker"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Panel } from "@/components/ui/panel"
import { ErrorState, LoadingState } from "@/components/ui/states"
import { Switch } from "@/components/ui/switch"
import { Textarea } from "@/components/ui/textarea"
import { api } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import { formatDateTime } from "@/lib/format"
import { toastError } from "@/lib/hooks"
import type { Permission, Role } from "@/lib/types"

export function RoleDetailView() {
  const { id } = useParams<{ id: string }>()
  const role = useQuery({ queryKey: ["roles", id], queryFn: () => api<Role>(`/roles/${id}`) })
  const catalogue = usePermissions()

  if (role.isPending || catalogue.isPending) return <LoadingState />
  if (role.isError) return <ErrorState error={role.error} onRetry={() => void role.refetch()} />
  if (catalogue.isError) return <ErrorState error={catalogue.error} />
  // Keyed by updated_at so the editor re-initialises after every save.
  return <RoleEditor key={role.data.updated_at} role={role.data} catalogue={catalogue.data} />
}

function RoleEditor({ role: r, catalogue }: { role: Role; catalogue: Permission[] }) {
  const id = r.id
  const { can } = useAuth()
  const qc = useQueryClient()
  const router = useRouter()

  const [name, setName] = useState(r.name)
  const [description, setDescription] = useState(r.description)
  const [perms, setPerms] = useState<Set<string>>(() => new Set(r.permissions))
  const [confirm, setConfirm] = useState<"delete" | "clone" | null>(null)
  const [cloneName, setCloneName] = useState("")

  const onSaved = (r: Role) => {
    qc.setQueryData(["roles", id], r)
    void qc.invalidateQueries({ queryKey: ["roles"], exact: true })
  }

  const save = useMutation({
    mutationFn: (body: Partial<{ name: string; description: string; permissions: string[]; is_active: boolean }>) =>
      api<Role>(`/roles/${id}`, { method: "PATCH", body }),
    onSuccess: (r) => { onSaved(r); toast.success("Role saved") },
    onError: (e) => toastError(e),
  })

  const editable = can("roles.manage") && !r.is_system
  const permsChanged = [...perms].sort().join() !== [...r.permissions].sort().join()
  const dirty = name !== r.name || description !== r.description || permsChanged

  return (
    <>
      <Button variant="ghost" size="sm" asChild className="mb-3 -ml-2 text-muted-foreground">
        <Link href="/admin/roles"><ArrowLeft className="size-3.5" /> Roles</Link>
      </Button>
      <PageHeader
        title={r.name}
        description={<span className="font-mono text-xs">{r.key}</span>}
        meta={
          <span className="inline-flex gap-1">
            {r.is_system ? <Badge variant="secondary"><Lock /> System role</Badge> : <Badge variant="outline">Custom role</Badge>}
            {!r.is_active && <Badge variant="info">Disabled</Badge>}
          </span>
        }
        actions={
          <>
            {can("roles.manage") && (
              <Button variant="outline" onClick={() => { setCloneName(`${r.name} (copy)`); setConfirm("clone") }}>
                <Copy className="size-4" /> Clone
              </Button>
            )}
            {editable && (
              <Button variant="destructive" onClick={() => setConfirm("delete")} disabled={r.user_count > 0}
                title={r.user_count > 0 ? "Reassign its users before deleting" : undefined}>
                <Trash2 className="size-4" /> Delete
              </Button>
            )}
          </>
        }
      />

      {r.is_system && (
        <p className="mb-4 rounded-md border bg-muted/60 px-3 py-2 text-xs text-muted-foreground">
          System roles are defined in code and kept identical across upgrades. Clone this role to customise its permissions.
        </p>
      )}

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_minmax(0,340px)]">
        <Panel
          title="Permissions"
          description={`${perms.size} of ${catalogue.length} granted`}
          actions={editable && (
            <Button size="sm" disabled={!dirty || save.isPending}
              onClick={() => save.mutate({ name, description, permissions: [...perms] })}>
              {save.isPending && <Loader2 className="size-3.5 animate-spin" />} Save changes
            </Button>
          )}
        >
          <PermissionEditor catalogue={catalogue} value={perms} onChange={setPerms} editable={editable} />
        </Panel>

        <div className="flex flex-col gap-5">
          <Panel title="Details">
            <div className="flex flex-col gap-4">
              <Field id="r-name" label="Name">
                <Input id="r-name" value={name} disabled={!editable} onChange={(e) => setName(e.target.value)} />
              </Field>
              <Field id="r-desc" label="Description">
                <Textarea id="r-desc" rows={3} value={description} disabled={!editable} onChange={(e) => setDescription(e.target.value)} />
              </Field>
              {editable && (
                <div className="flex items-center justify-between rounded-md border px-3 py-2">
                  <div>
                    <p className="text-[13px]">Role enabled</p>
                    <p className="text-[11px] text-muted-foreground">Disabled roles grant no permissions.</p>
                  </div>
                  <Switch checked={r.is_active} disabled={save.isPending}
                    onCheckedChange={(v) => save.mutate({ is_active: v })} aria-label="Role enabled" />
                </div>
              )}
              <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-xs">
                <dt className="text-muted-foreground">Assigned users</dt>
                <dd>
                  {r.user_count > 0 && can("users.read") ? (
                    <Link href={`/admin/users?role=${r.id}`} className="text-primary hover:underline">{r.user_count}</Link>
                  ) : r.user_count}
                </dd>
                <dt className="text-muted-foreground">Updated</dt><dd>{formatDateTime(r.updated_at)}</dd>
              </dl>
            </div>
          </Panel>
        </div>
      </div>

      <ConfirmDialog
        open={confirm === "delete"}
        onOpenChange={(o) => !o && setConfirm(null)}
        title="Delete role"
        description={`“${r.name}” will be permanently deleted. This is recorded in the audit log.`}
        confirmLabel="Delete role"
        destructive
        onConfirm={async () => {
          try {
            await api(`/roles/${id}`, { method: "DELETE" })
            void qc.invalidateQueries({ queryKey: ["roles"] })
            toast.success("Role deleted")
            router.replace("/admin/roles")
          } catch (e) {
            toastError(e)
            throw e
          }
        }}
      />
      <ConfirmDialog
        open={confirm === "clone"}
        onOpenChange={(o) => !o && setConfirm(null)}
        title="Clone role"
        description="Creates a custom role with the same permissions."
        confirmLabel="Clone"
        onConfirm={async () => {
          try {
            const c = await api<Role>(`/roles/${id}/clone`, { method: "POST", body: { name: cloneName } })
            void qc.invalidateQueries({ queryKey: ["roles"] })
            toast.success("Role cloned")
            router.push(`/admin/roles/${c.id}`)
          } catch (e) {
            toastError(e)
            throw e
          }
        }}
      >
        <Field id="clone-name" label="New role name">
          <Input id="clone-name" value={cloneName} onChange={(e) => setCloneName(e.target.value)} />
        </Field>
      </ConfirmDialog>
    </>
  )
}
