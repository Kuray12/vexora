"use client"

import { useMutation, useQueryClient } from "@tanstack/react-query"
import { Loader2 } from "lucide-react"
import { useState, type FormEvent } from "react"

import { Field, FormError } from "@/components/auth/form-bits"
import { RolePicker } from "@/components/admin/users/role-picker"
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
import { api, errorLines } from "@/lib/api"
import type { User } from "@/lib/types"

export function CreateUserDialog({
  open,
  onOpenChange,
  onCreated,
}: {
  open: boolean
  onOpenChange: (o: boolean) => void
  onCreated: (user: User, temporaryPassword: string) => void
}) {
  const qc = useQueryClient()
  const [email, setEmail] = useState("")
  const [username, setUsername] = useState("")
  const [fullName, setFullName] = useState("")
  const [roleIds, setRoleIds] = useState<string[]>([])
  const [errors, setErrors] = useState<string[] | null>(null)

  const reset = () => {
    setEmail("")
    setUsername("")
    setFullName("")
    setRoleIds([])
    setErrors(null)
  }

  const create = useMutation({
    mutationFn: () =>
      api<{ user: User; temporary_password: string }>("/users", {
        method: "POST",
        body: { email, username, full_name: fullName, role_ids: roleIds },
      }),
    onSuccess: (r) => {
      void qc.invalidateQueries({ queryKey: ["users"] })
      reset()
      onOpenChange(false)
      onCreated(r.user, r.temporary_password)
    },
    onError: (err) => setErrors(errorLines(err)),
  })

  function submit(e: FormEvent) {
    e.preventDefault()
    setErrors(null)
    create.mutate()
  }

  return (
    <Dialog open={open} onOpenChange={(o) => { if (!create.isPending) { onOpenChange(o); if (!o) reset() } }}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>Create user</DialogTitle>
          <DialogDescription>
            A temporary password is generated and shown once. The user must change it at first sign-in.
          </DialogDescription>
        </DialogHeader>
        <form id="create-user" onSubmit={submit} className="grid gap-4 sm:grid-cols-2">
          <Field id="cu-name" label="Full name" className="sm:col-span-2">
            <Input id="cu-name" required value={fullName} onChange={(e) => setFullName(e.target.value)} />
          </Field>
          <Field id="cu-email" label="E-mail">
            <Input id="cu-email" type="email" required value={email} onChange={(e) => setEmail(e.target.value)} />
          </Field>
          <Field id="cu-username" label="Username" hint="3–64 characters: letters, digits, . _ -">
            <Input id="cu-username" required value={username} onChange={(e) => setUsername(e.target.value)} />
          </Field>
          <div className="sm:col-span-2">
            <RolePicker value={roleIds} onChange={setRoleIds} />
          </div>
          <div className="sm:col-span-2"><FormError lines={errors} /></div>
        </form>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)} disabled={create.isPending}>Cancel</Button>
          <Button type="submit" form="create-user" disabled={create.isPending}>
            {create.isPending && <Loader2 className="size-4 animate-spin" />} Create user
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
