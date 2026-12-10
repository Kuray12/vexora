"use client"

import { useMutation, useQueryClient } from "@tanstack/react-query"
import Link from "next/link"
import { useRouter } from "next/navigation"
import { Loader2, Lock, Plus } from "lucide-react"
import { useState, type FormEvent } from "react"
import { toast } from "sonner"

import { Field, FormError } from "@/components/auth/form-bits"
import { PageHeader } from "@/components/layout/page-header"
import { useRoles } from "@/components/admin/users/role-picker"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { ErrorState, LoadingState } from "@/components/ui/states"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { Textarea } from "@/components/ui/textarea"
import { api, errorLines } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import type { Role } from "@/lib/types"

export function RolesView() {
  const { can } = useAuth()
  const roles = useRoles()
  const router = useRouter()
  const [createOpen, setCreateOpen] = useState(false)

  return (
    <>
      <PageHeader
        title="Roles & Permissions"
        description="System roles are read-only; clone one to create a custom variant. Permission changes apply to active sessions immediately."
        actions={can("roles.manage") && (
          <Button onClick={() => setCreateOpen(true)}><Plus className="size-4" /> Create role</Button>
        )}
      />
      <div className="rounded-lg border bg-card">
        {roles.isPending ? <LoadingState /> : roles.isError ? <ErrorState error={roles.error} onRetry={() => void roles.refetch()} /> : (
          <>
            <div className="hidden md:block">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Role</TableHead>
                    <TableHead>Type</TableHead>
                    <TableHead className="text-right">Permissions</TableHead>
                    <TableHead className="text-right">Users</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {roles.data.map((r) => (
                    <TableRow key={r.id} className="cursor-pointer" onClick={() => router.push(`/admin/roles/${r.id}`)}>
                      <TableCell className="max-w-xl">
                        <Link href={`/admin/roles/${r.id}`} onClick={(e) => e.stopPropagation()}
                          className="flex items-center gap-1.5 font-medium hover:underline">
                          {r.is_system && <Lock className="size-3 text-subtle" aria-label="System role" />}
                          {r.name}
                        </Link>
                        <p className="truncate text-xs text-muted-foreground">{r.description}</p>
                      </TableCell>
                      <TableCell>
                        <span className="inline-flex gap-1">
                          {r.is_system ? <Badge variant="secondary">System</Badge> : <Badge variant="outline">Custom</Badge>}
                          {!r.is_active && <Badge variant="info">Disabled</Badge>}
                        </span>
                      </TableCell>
                      <TableCell className="tabular text-right">{r.permissions.length}</TableCell>
                      <TableCell className="tabular text-right">{r.user_count}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
            <ul className="divide-y md:hidden">
              {roles.data.map((r) => (
                <li key={r.id}>
                  <Link href={`/admin/roles/${r.id}`} className="flex flex-col gap-1 px-4 py-3">
                    <span className="flex items-center gap-1.5 font-medium">
                      {r.is_system && <Lock className="size-3 text-subtle" />} {r.name}
                      {!r.is_active && <Badge variant="info">Disabled</Badge>}
                    </span>
                    <span className="text-xs text-muted-foreground">
                      {r.permissions.length} permissions · {r.user_count} users
                    </span>
                  </Link>
                </li>
              ))}
            </ul>
          </>
        )}
      </div>
      {can("roles.manage") && roles.data && (
        <CreateRoleDialog open={createOpen} onOpenChange={setCreateOpen} roles={roles.data} />
      )}
    </>
  )
}

function CreateRoleDialog({ open, onOpenChange, roles }: {
  open: boolean
  onOpenChange: (o: boolean) => void
  roles: Role[]
}) {
  const qc = useQueryClient()
  const router = useRouter()
  const [name, setName] = useState("")
  const [description, setDescription] = useState("")
  const [base, setBase] = useState("blank")
  const [errors, setErrors] = useState<string[] | null>(null)

  const create = useMutation({
    mutationFn: () =>
      base === "blank"
        ? api<Role>("/roles", { method: "POST", body: { name, description, permissions: [] } })
        : api<Role>(`/roles/${base}/clone`, { method: "POST", body: { name, description: description || undefined } }),
    onSuccess: (role) => {
      void qc.invalidateQueries({ queryKey: ["roles"] })
      toast.success(`Role “${role.name}” created`)
      onOpenChange(false)
      router.push(`/admin/roles/${role.id}`)
    },
    onError: (e) => setErrors(errorLines(e)),
  })

  function submit(e: FormEvent) {
    e.preventDefault()
    setErrors(null)
    create.mutate()
  }

  return (
    <Dialog open={open} onOpenChange={(o) => !create.isPending && onOpenChange(o)}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>Create role</DialogTitle>
          <DialogDescription>Start empty or copy the permissions of an existing role, then adjust them.</DialogDescription>
        </DialogHeader>
        <form id="create-role" onSubmit={submit} className="flex flex-col gap-4">
          <Field id="cr-name" label="Name">
            <Input id="cr-name" required minLength={2} maxLength={100} value={name} onChange={(e) => setName(e.target.value)} />
          </Field>
          <Field id="cr-desc" label="Description">
            <Textarea id="cr-desc" rows={2} maxLength={500} value={description} onChange={(e) => setDescription(e.target.value)} />
          </Field>
          <Field id="cr-base" label="Start from">
            <Select value={base} onValueChange={setBase}>
              <SelectTrigger id="cr-base"><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="blank">No permissions</SelectItem>
                {roles.map((r) => <SelectItem key={r.id} value={r.id}>Copy of {r.name}</SelectItem>)}
              </SelectContent>
            </Select>
          </Field>
          <FormError lines={errors} />
        </form>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)} disabled={create.isPending}>Cancel</Button>
          <Button type="submit" form="create-role" disabled={create.isPending || name.trim().length < 2}>
            {create.isPending && <Loader2 className="size-4 animate-spin" />} Create role
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
