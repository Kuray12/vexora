"use client"

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { useRouter } from "next/navigation"
import { Loader2 } from "lucide-react"
import { useState, type FormEvent } from "react"
import { toast } from "sonner"

import { Field, FormError } from "@/components/auth/form-bits"
import { InvestigationStatusBadge } from "@/components/soc-operations/investigations/badges"
import { Button } from "@/components/ui/button"
import {
  Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle,
} from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { LoadingState } from "@/components/ui/states"
import { Textarea } from "@/components/ui/textarea"
import { api, errorLines } from "@/lib/api"
import type { Investigation } from "@/lib/investigations"
import type { Page } from "@/lib/types"
import { cn } from "@/lib/utils"

/** Create an investigation, optionally seeded with alerts. Navigates to it. */
export function CreateInvestigationDialog({ alertIds = [], defaultTitle = "", onClose }: {
  alertIds?: string[]; defaultTitle?: string; onClose: () => void
}) {
  const qc = useQueryClient()
  const router = useRouter()
  const [title, setTitle] = useState(defaultTitle)
  const [description, setDescription] = useState("")
  const [errors, setErrors] = useState<string[] | null>(null)
  const create = useMutation({
    mutationFn: () => api<Investigation>("/investigations", {
      method: "POST", body: { title, description: description || null, alert_ids: alertIds },
    }),
    onSuccess: (inv) => {
      void qc.invalidateQueries({ queryKey: ["investigations"] })
      void qc.invalidateQueries({ queryKey: ["alerts"] })
      toast.success(`${inv.ref} created`)
      onClose()
      router.push(`/investigations/${inv.id}`)
    },
    onError: (e) => setErrors(errorLines(e)),
  })
  function submit(e: FormEvent) { e.preventDefault(); setErrors(null); create.mutate() }
  return (
    <Dialog open onOpenChange={(o) => !o && !create.isPending && onClose()}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>New investigation</DialogTitle>
          <DialogDescription>
            {alertIds.length ? `${alertIds.length} alert(s) will be linked and moved to "Investigating".` : "You can link alerts from the Alerts page afterwards."} You become the assignee.
          </DialogDescription>
        </DialogHeader>
        <form id="inv-create" onSubmit={submit} className="flex flex-col gap-3">
          <Field id="inv-title" label="Title"><Input id="inv-title" required minLength={3} maxLength={300} value={title} onChange={(e) => setTitle(e.target.value)} /></Field>
          <Field id="inv-desc" label="Description (optional)"><Textarea id="inv-desc" rows={3} value={description} onChange={(e) => setDescription(e.target.value)} /></Field>
          <FormError lines={errors} />
        </form>
        <DialogFooter>
          <Button variant="outline" onClick={onClose} disabled={create.isPending}>Cancel</Button>
          <Button type="submit" form="inv-create" disabled={create.isPending}>{create.isPending && <Loader2 className="size-4 animate-spin" />} Create investigation</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

/** Link alerts to an existing open investigation. */
export function AddToInvestigationDialog({ alertIds, onClose }: { alertIds: string[]; onClose: () => void }) {
  const qc = useQueryClient()
  const [q, setQ] = useState("")
  const [target, setTarget] = useState<string | null>(null)
  const [errors, setErrors] = useState<string[] | null>(null)
  const list = useQuery({
    queryKey: ["investigations", "pick", q],
    queryFn: () => {
      const qs = new URLSearchParams({ page_size: "20" })
      qs.append("status", "open"); qs.append("status", "in_progress")
      if (q) qs.set("q", q)
      return api<Page<Investigation>>(`/investigations?${qs.toString()}`)
    },
  })
  const add = useMutation({
    mutationFn: () => api<{ added: number }>(`/investigations/${target}/alerts`, { method: "POST", body: { alert_ids: alertIds } }),
    onSuccess: (r) => {
      void qc.invalidateQueries({ queryKey: ["investigations"] })
      void qc.invalidateQueries({ queryKey: ["alerts"] })
      void qc.invalidateQueries({ queryKey: ["alert"] })
      toast.success(r.added ? `${r.added} alert(s) linked` : "Already linked")
      onClose()
    },
    onError: (e) => setErrors(errorLines(e)),
  })
  return (
    <Dialog open onOpenChange={(o) => !o && !add.isPending && onClose()}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>Add to investigation</DialogTitle>
          <DialogDescription>Link {alertIds.length} alert(s) to an open investigation.</DialogDescription>
        </DialogHeader>
        <Input aria-label="Search investigations" placeholder="Search title or INV-number" value={q} onChange={(e) => setQ(e.target.value)} />
        {list.isPending ? <LoadingState /> : (
          <ul className="max-h-72 divide-y overflow-y-auto rounded-md border" role="listbox" aria-label="Open investigations">
            {list.data?.items.length === 0 && <li className="px-3 py-4 text-center text-xs text-muted-foreground">No open investigation found.</li>}
            {list.data?.items.map((inv) => (
              <li key={inv.id}>
                <button type="button" role="option" aria-selected={target === inv.id} onClick={() => setTarget(inv.id)}
                  className={cn("flex w-full items-center gap-2 px-3 py-2 text-left text-xs hover:bg-muted", target === inv.id && "bg-primary/10")}>
                  <span className="font-mono text-subtle">{inv.ref}</span>
                  <span className="line-clamp-1 flex-1">{inv.title}</span>
                  <InvestigationStatusBadge status={inv.status} />
                </button>
              </li>
            ))}
          </ul>
        )}
        <FormError lines={errors} />
        <DialogFooter>
          <Button variant="outline" onClick={onClose} disabled={add.isPending}>Cancel</Button>
          <Button onClick={() => add.mutate()} disabled={!target || add.isPending}>{add.isPending && <Loader2 className="size-4 animate-spin" />} Link alerts</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
