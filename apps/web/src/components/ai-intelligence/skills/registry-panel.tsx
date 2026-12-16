"use client"

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { ShieldAlert, ShieldCheck } from "lucide-react"
import { useState } from "react"
import { toast } from "sonner"

import { ReviewSummary } from "@/components/ai-intelligence/skills/skill-ui"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Panel } from "@/components/ui/panel"
import { ErrorState, LoadingState } from "@/components/ui/states"
import { api } from "@/lib/api"
import { toastError } from "@/lib/hooks"
import type { RegistryListing, RegistryPackage, SandboxStatus, SkillReview } from "@/lib/skills"

interface RegistryInspection { publisher: string; key_id: string; sha256: string; review: SkillReview; entry: RegistryPackage }

/** Packages offered by the administrator-configured registry (skills.read lists, skills.manage installs). */
export function RegistryPackages({ manage }: { manage: boolean }) {
  const cfg = useQuery({ queryKey: ["skills", "registry"], queryFn: () => api<{ url: string | null }>("/skills/registry") })
  const list = useQuery({
    queryKey: ["skills", "registry", "packages"],
    queryFn: () => api<RegistryListing>("/skills/registry/packages"),
    enabled: !!cfg.data?.url,
    retry: false,
  })
  const [review, setReview] = useState<RegistryPackage | null>(null)
  if (!cfg.data?.url) return null
  return (
    <section aria-label="Skill registry" data-testid="registry">
      <h2 className="mb-2 flex items-center gap-2 text-xs font-medium tracking-wide text-subtle uppercase">
        Registry: {list.data?.name ?? new URL(cfg.data.url).host}
        <span className="font-normal normal-case">signed packages, verified before install</span>
      </h2>
      {list.isPending ? <LoadingState /> : list.isError ? <ErrorState error={list.error} /> : (
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
          {list.data.packages.length === 0 && <p className="text-xs text-muted-foreground">The registry lists no packages.</p>}
          {list.data.packages.map((p) => (
            <div key={`${p.key}@${p.version}`} className="flex flex-col rounded-lg border bg-card p-3" data-testid={`registry-${p.key}`}>
              <p className="text-sm font-medium break-words">{p.title}</p>
              <p className="mt-0.5 flex flex-wrap items-center gap-1 text-[11px] text-subtle">
                <Badge variant="outline" className="text-[10px]">Signed</Badge>
                {p.trusted
                  ? <Badge variant="success" className="text-[10px]"><ShieldCheck className="size-3" /> {p.trusted_publisher}</Badge>
                  : <Badge variant="warning" className="text-[10px]"><ShieldAlert className="size-3" /> untrusted publisher</Badge>}
                {p.state === "update" && <Badge variant="warning" className="text-[10px]">update {p.installed_version} → {p.version}</Badge>}
                {p.state === "installed" && <Badge variant="info" className="text-[10px]">installed</Badge>}
                {p.state === "conflict" && <Badge variant="critical" className="text-[10px]">{p.installed_signer_key_id && p.installed_signer_key_id !== p.publisher_key_id ? "other publisher installed" : "key in use"}</Badge>}
                <span>v{p.version}</span>
              </p>
              {p.description && <p className="mt-1.5 line-clamp-3 flex-1 text-xs text-muted-foreground">{p.description}</p>}
              {p.reason && <p className="mt-1 text-[11px] text-sev-medium">{p.reason}</p>}
              <p className="mt-1 font-mono text-[10px] text-subtle">key {p.publisher_key_id}</p>
              {manage && p.can_install && (
                <Button size="xs" variant="outline" className="mt-2 self-start" onClick={() => setReview(p)}>Review &amp; install</Button>
              )}
            </div>
          ))}
        </div>
      )}
      {review && <RegistryInstall pkg={review} onClose={() => setReview(null)} />}
    </section>
  )
}

function RegistryInstall({ pkg, onClose }: { pkg: RegistryPackage; onClose: () => void }) {
  const qc = useQueryClient()
  const [accept, setAccept] = useState(false)
  const body = { key: pkg.key, version: pkg.version }
  const inspect = useQuery({
    queryKey: ["skills", "registry", "inspect", pkg.key, pkg.version],
    queryFn: () => api<RegistryInspection>("/skills/registry/inspect", { method: "POST", body }),
    retry: false,
  })
  const install = useMutation({
    mutationFn: () => api("/skills/registry/install", { method: "POST", body: { ...body, accept_permissions: true } }),
    onSuccess: () => { toast.success(`${pkg.title} installed`); void qc.invalidateQueries({ queryKey: ["skills"] }); onClose() },
    onError: (e) => toastError(e),
  })
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-xl">
        <DialogHeader><DialogTitle>{pkg.title} v{pkg.version}</DialogTitle></DialogHeader>
        {inspect.isPending ? <LoadingState /> : inspect.isError ? <ErrorState error={inspect.error} /> : <>
          <p className="text-xs">Downloaded, sha256 matches the registry, signed by <span className="font-medium">{inspect.data.publisher}</span> <span className="font-mono text-subtle">({inspect.data.key_id})</span>; signature verified.</p>
          <ReviewSummary review={inspect.data.review} />
          <label className="flex items-center gap-2 text-xs"><input type="checkbox" checked={accept} onChange={(e) => setAccept(e.target.checked)} /> I reviewed the permissions and tools this skill uses.</label>
          <Button disabled={!accept || !inspect.data.review.ok || install.isPending} onClick={() => install.mutate()}>Install</Button>
        </>}
      </DialogContent>
    </Dialog>
  )
}

/** Registry URL (skills.manage). No default registry exists. */
export function RegistrySettings() {
  const qc = useQueryClient()
  const cfg = useQuery({ queryKey: ["skills", "registry"], queryFn: () => api<{ url: string | null }>("/skills/registry") })
  const [url, setUrl] = useState<string | null>(null)
  const value = url ?? cfg.data?.url ?? ""
  const save = useMutation({
    mutationFn: (next: string | null) => api<{ url: string | null }>("/skills/registry", { method: "PUT", body: { url: next } }),
    onSuccess: (r) => { setUrl(null); toast.success(r.url ? "Registry saved" : "Registry removed"); void qc.invalidateQueries({ queryKey: ["skills", "registry"] }) },
    onError: (e) => toastError(e),
  })
  return (
    <Panel title="Skill registry" description="An https URL of a JSON index of signed skill packages (your vendor or partner provides it). Packages install only after their sha256 matches the index and their signature verifies against a trusted publisher below.">
      <div className="flex flex-col gap-1.5">
        <Input aria-label="Registry index URL" placeholder="https://registry.example.com/vexora/index.json" className="h-8 font-mono text-xs" value={value} onChange={(e) => setUrl(e.target.value)} />
        <div className="flex gap-2">
          <Button size="sm" variant="outline" disabled={save.isPending || !value.trim() || value === cfg.data?.url} onClick={() => save.mutate(value.trim())}>Save</Button>
          {cfg.data?.url && <Button size="sm" variant="ghost" disabled={save.isPending} onClick={() => save.mutate(null)}>Remove</Button>}
        </div>
      </div>
    </Panel>
  )
}

/** Whether the optional sandbox runner for code steps is alive. */
export function SandboxRunnerStatus() {
  const q = useQuery({ queryKey: ["skills", "sandbox"], queryFn: () => api<SandboxStatus>("/skills/sandbox/status"), refetchInterval: 30_000 })
  return (
    <Panel title="Sandbox runner" description="Runs the code steps of signed or custom skills in an isolated container (no network, read-only, CPU/memory/time limits). Optional: docker compose --profile sandbox up -d sandbox.">
      {q.isPending ? <LoadingState /> : q.isError ? <ErrorState error={q.error} /> : (
        <p className="flex items-center gap-2 text-xs" data-testid="sandbox-status">
          <Badge variant={q.data.available ? "success" : "planned"}>{q.data.available ? "available" : q.data.configured ? "not running" : "not configured"}</Badge>
          {q.data.available
            ? <span className="text-subtle">heartbeat {q.data.last_heartbeat_age_s}s ago · runner {q.data.runner?.version} · rlimits {q.data.runner?.rlimits ? "on" : "off"}</span>
            : <span className="text-subtle">{q.data.reason}</span>}
        </p>
      )}
    </Panel>
  )
}
