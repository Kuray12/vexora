"use client"

import { useMutation, useQueryClient } from "@tanstack/react-query"
import { useRouter } from "next/navigation"
import { Loader2 } from "lucide-react"
import { useState, type FormEvent } from "react"
import { toast } from "sonner"

import { Field, FormError } from "@/components/auth/form-bits"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import {
  Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle,
} from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Textarea } from "@/components/ui/textarea"
import { api, errorLines } from "@/lib/api"
import { CATEGORIES, STATUS_LABEL, type Incident, type IncidentStatus } from "@/lib/incidents"

const STATUS_VARIANT = {
  new: "outline", acknowledged: "info", containment: "critical", eradication: "high", recovery: "warning", closed: "success",
} as const
const PRIORITY_VARIANT = { P1: "critical", P2: "high", P3: "warning", P4: "info" } as const

export function IncidentStatusBadge({ status }: { status: IncidentStatus }) {
  return <Badge variant={STATUS_VARIANT[status]}>{STATUS_LABEL[status]}</Badge>
}

export function PriorityBadge({ priority }: { priority: Incident["priority"] }) {
  return <Badge variant={PRIORITY_VARIANT[priority]} className="font-mono">{priority}</Badge>
}

/** Raise an incident, optionally from investigations / alerts. Navigates to it. */
export function CreateIncidentDialog({ investigationIds = [], alertIds = [], defaultTitle = "", defaultSummary = "", onClose }: {
  investigationIds?: string[]; alertIds?: string[]; defaultTitle?: string; defaultSummary?: string; onClose: () => void
}) {
  const qc = useQueryClient()
  const router = useRouter()
  const [title, setTitle] = useState(defaultTitle)
  const [summary, setSummary] = useState(defaultSummary)
  const [category, setCategory] = useState<keyof typeof CATEGORIES>("other")
  const [priority, setPriority] = useState<string>("")
  const [errors, setErrors] = useState<string[] | null>(null)
  const create = useMutation({
    mutationFn: () => api<Incident>("/incidents", {
      method: "POST",
      body: { title, summary: summary || null, category, priority: priority || null, investigation_ids: investigationIds, alert_ids: alertIds },
    }),
    onSuccess: (inc) => {
      void qc.invalidateQueries({ queryKey: ["incidents"] })
      void qc.invalidateQueries({ queryKey: ["investigations"] })
      toast.success(`${inc.ref} raised`)
      onClose()
      router.push(`/incidents/${inc.id}`)
    },
    onError: (e) => setErrors(errorLines(e)),
  })
  function submit(e: FormEvent) { e.preventDefault(); setErrors(null); create.mutate() }
  const linked = investigationIds.length + alertIds.length
  return (
    <Dialog open onOpenChange={(o) => !o && !create.isPending && onClose()}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>Raise incident</DialogTitle>
          <DialogDescription>
            {linked ? `${investigationIds.length} investigation(s) and ${alertIds.length} alert(s) will be linked. ` : ""}
            Severity defaults to the highest linked evidence; detection time is the earliest linked alert.
          </DialogDescription>
        </DialogHeader>
        <form id="inc-create" onSubmit={submit} className="flex flex-col gap-3">
          <Field id="inc-title" label="Title"><Input id="inc-title" required minLength={3} maxLength={300} value={title} onChange={(e) => setTitle(e.target.value)} /></Field>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field id="inc-cat" label="Category">
              <select id="inc-cat" className="h-9 w-full rounded-md border bg-background px-2 text-sm" value={category} onChange={(e) => setCategory(e.target.value as keyof typeof CATEGORIES)}>
                {Object.entries(CATEGORIES).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
              </select>
            </Field>
            <Field id="inc-prio" label="Priority">
              <select id="inc-prio" className="h-9 w-full rounded-md border bg-background px-2 text-sm" value={priority} onChange={(e) => setPriority(e.target.value)}>
                <option value="">From severity</option>
                {["P1", "P2", "P3", "P4"].map((p) => <option key={p} value={p}>{p}</option>)}
              </select>
            </Field>
          </div>
          <Field id="inc-sum" label="Summary (optional)"><Textarea id="inc-sum" rows={4} value={summary} onChange={(e) => setSummary(e.target.value)} /></Field>
          <FormError lines={errors} />
        </form>
        <DialogFooter>
          <Button variant="outline" onClick={onClose} disabled={create.isPending}>Cancel</Button>
          <Button type="submit" form="inc-create" disabled={create.isPending}>{create.isPending && <Loader2 className="size-4 animate-spin" />} Raise incident</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
