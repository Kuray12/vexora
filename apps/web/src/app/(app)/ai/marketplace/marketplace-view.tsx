"use client"

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import Link from "next/link"
import { KeyRound, PackageOpen, Search, Settings2 } from "lucide-react"
import { useState } from "react"
import { toast } from "sonner"

import { PageHeader } from "@/components/layout/page-header"
import { RegistryPackages, RegistrySettings, SandboxRunnerStatus } from "@/components/ai-intelligence/skills/registry-panel"
import { ReviewSummary } from "@/components/ai-intelligence/skills/skill-ui"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Panel } from "@/components/ui/panel"
import { Switch } from "@/components/ui/switch"
import { ErrorState, LoadingState } from "@/components/ui/states"
import { Textarea } from "@/components/ui/textarea"
import { api } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import { formatRelative } from "@/lib/format"
import { toastError } from "@/lib/hooks"
import type { CatalogItem, SkillReview } from "@/lib/skills"
import { safeHref } from "@/lib/safe-href"

const AGENT_LABEL: Record<string, string> = { triage: "L1 Triage", investigator: "L2 Investigator", responder: "L2 Responder", intel: "L2 Intel", hunter: "L3 Hunter" }
const isOn = (c: CatalogItem) => c.enabled ?? c.state !== "available"

interface Publisher { id: string; name: string; key_id: string; added_at: string; revoked_at: string | null }
interface Inspection { publisher: string; key_id: string; sha256: string; review: SkillReview }

export function MarketplaceView() {
  const { can } = useAuth()
  const manage = can("skills.manage")
  const qc = useQueryClient()
  const cat = useQuery({ queryKey: ["skills", "catalog"], queryFn: () => api<CatalogItem[]>("/skills/catalog") })
  const [review, setReview] = useState<CatalogItem | null>(null)
  const [accept, setAccept] = useState(false)
  const [importing, setImporting] = useState(false)
  const [advanced, setAdvanced] = useState(false)
  const [search, setSearch] = useState("")
  const [category, setCategory] = useState<string | null>(null)
  const [status, setStatus] = useState<"all" | "on" | "off">("all")
  const groupOf = (c: CatalogItem) => c.source === "bundled" ? "VEXORA tool skills" : c.category ?? "Other"
  const all = cat.data ?? []
  const categories = [...new Set(all.map(groupOf))].sort()
  const shown = all.filter((c) =>
    (!category || groupOf(c) === category) &&
    (status === "all" || (status === "on" ? isOn(c) : !isOn(c))) &&
    (!search || `${c.name} ${c.description} ${c.tags.join(" ")}`.toLowerCase().includes(search.toLowerCase())))
  const groups = categories.map((g) => [g, shown.filter((c) => groupOf(c) === g)] as const).filter(([, l]) => l.length)
  const onCount = all.filter(isOn).length
  const toggle = useMutation({
    mutationFn: async ({ c, on }: { c: CatalogItem; on: boolean }) => {
      if (on && !c.skill_id) return api(`/skills/catalog/${c.key}/install`, { method: "POST", body: { accept_permissions: true } })
      return api(`/skills/${c.skill_id}/enabled`, { method: "POST", body: { enabled: on } })
    },
    onSuccess: (_, v) => { toast.success(`${v.c.name} ${v.on ? "enabled" : "disabled"}`); void qc.invalidateQueries({ queryKey: ["skills"] }); void qc.invalidateQueries({ queryKey: ["copilot"] }) },
    onError: (e) => toastError(e),
  })
  const install = useMutation({
    mutationFn: (key: string) => api(`/skills/catalog/${key}/install`, { method: "POST", body: { accept_permissions: true } }),
    onSuccess: () => { toast.success("Skill installed and enabled"); setReview(null); void qc.invalidateQueries({ queryKey: ["skills"] }) },
    onError: (e) => toastError(e),
  })
  return (
    <>
      <PageHeader title="Skill Marketplace"
        description="Curated, licence-checked skills for the SOC agents. Switch a skill on and it is installed and assigned to the agents shown on its card (change that in Agent Hub); switch it off and the agents stop using it. Every skill passes a static security review; open Details to read it."
        actions={manage && <Button variant="ghost" onClick={() => setAdvanced(true)}><Settings2 className="size-4" /> Advanced</Button>} />
      <div>
        <div className="mb-4 flex flex-wrap items-center gap-2">
          <div className="relative w-full max-w-sm"><Search className="absolute top-2.5 left-2.5 size-3.5 text-subtle" />
            <Input aria-label="Search skills" className="h-9 pl-8" placeholder="Search skills (phishing, kerberos, ransomware…)" value={search} onChange={(e) => setSearch(e.target.value)} /></div>
          <select aria-label="Category" className="h-9 rounded-md border bg-background px-2 text-sm" value={category ?? ""} onChange={(e) => setCategory(e.target.value || null)}>
            <option value="">All categories ({all.length})</option>
            {categories.map((g) => <option key={g} value={g}>{g} ({all.filter((c) => groupOf(c) === g).length})</option>)}
          </select>
          <div className="flex rounded-md border p-0.5 text-xs" role="radiogroup" aria-label="Status">
            {([["all", "All"], ["on", `Enabled (${onCount})`], ["off", "Not enabled"]] as const).map(([k, l]) => (
              <button key={k} type="button" role="radio" aria-checked={status === k} onClick={() => setStatus(k)}
                className={status === k ? "rounded bg-secondary px-2.5 py-1 font-medium" : "rounded px-2.5 py-1 text-muted-foreground"}>{l}</button>
            ))}
          </div>
        </div>
        {cat.isPending ? <LoadingState /> : cat.isError ? <ErrorState error={cat.error} /> : (
          <div className="flex flex-col gap-6" data-testid="catalog">
            {groups.length === 0 && <p className="rounded-lg border border-dashed px-4 py-8 text-center text-sm text-muted-foreground">No skill matches these filters.</p>}
            {groups.map(([g, list]) => (
              <section key={g} aria-label={g}>
                <h2 className="mb-2 flex items-center gap-2 text-xs font-medium tracking-wide text-subtle uppercase">{g}<span className="font-normal normal-case">{list.filter(isOn).length}/{list.length} enabled</span></h2>
                <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
                  {list.map((c) => (
                    <div key={c.key} className="flex flex-col rounded-lg border bg-card p-3" data-testid={`catalog-${c.key}`}>
                      <div className="flex items-start gap-2">
                        <p className="min-w-0 flex-1 text-sm font-medium break-words">{c.name}</p>
                        <Switch checked={isOn(c)} disabled={!manage || toggle.isPending || (!c.review.ok && !isOn(c))} aria-label={`Enable ${c.name}`}
                          onCheckedChange={(v) => toggle.mutate({ c, on: v })} />
                      </div>
                      <p className="mt-0.5 flex flex-wrap items-center gap-1 text-[11px] text-subtle">
                        <Badge variant="outline" className="text-[10px]">{c.source === "community" ? (c.publisher.startsWith("Clarus-IT") ? "VEXORA" : "Community") : "VEXORA tool"}</Badge>
                        {c.default && <Badge variant="info" className="text-[10px]">default pack</Badge>}
                        {c.state === "update" && <Badge variant="warning" className="text-[10px]">update {c.installed_version} → {c.version}</Badge>}
                        <span className="truncate">{c.source === "community" ? c.license : `v${c.version}`}</span>
                      </p>
                      <p className="mt-1.5 line-clamp-3 flex-1 text-xs text-muted-foreground">{c.description}</p>
                      <div className="mt-2 flex items-center gap-1.5">
                        {(c.copilot_agents ?? []).map((a) => <span key={a} className="rounded bg-muted px-1.5 py-0.5 text-[10px] text-muted-foreground">{AGENT_LABEL[a] ?? a}</span>)}
                        <button type="button" className="ml-auto text-[11px] text-primary hover:underline" onClick={() => { setAccept(false); setReview(c) }}>Details</button>
                      </div>
                    </div>
                  ))}
                </div>
              </section>
            ))}
            <RegistryPackages manage={manage} />
          </div>
        )}
      </div>
      <Dialog open={advanced} onOpenChange={setAdvanced}>
        <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-xl">
          <DialogHeader><DialogTitle>Advanced: partner packages</DialogTitle></DialogHeader>
          <p className="text-xs text-muted-foreground">Only needed to install skills from a partner or vendor outside this catalogue, from a package file or a registry. Their packages must be signed with a key you trust; revoking a key disables its skills.</p>
          <Button variant="outline" className="self-start" onClick={() => { setAdvanced(false); setImporting(true) }}><PackageOpen className="size-4" /> Import signed package</Button>
          <RegistrySettings />
          <Publishers />
          <SandboxRunnerStatus />
        </DialogContent>
      </Dialog>

      <Dialog open={review !== null} onOpenChange={(o) => !o && setReview(null)}>
        <DialogContent className="sm:max-w-xl">
          <DialogHeader><DialogTitle>{review?.name} v{review?.version}</DialogTitle></DialogHeader>
          {review && <>
            <p className="text-xs text-muted-foreground">{review.description}</p>
            {review.source === "community" && (
              <div className="rounded-sm border bg-muted/40 p-2 text-xs" data-testid="community-provenance">
                <p>Curated by VEXORA from <a className="text-primary hover:underline" href={safeHref(review.url)} target="_blank" rel="noreferrer noopener">{review.publisher}</a> (pinned commit) · licence {review.license}.</p>
                <p className="mt-0.5">Works with any configured AI provider (cloud or local). On install it guides: <span className="font-mono">{review.agents?.join(", ")}</span> (changeable later).</p>
              </div>
            )}
            <ReviewSummary review={review.review} />
            <p className="font-mono text-[10px] break-all text-subtle">sha256 {review.sha256}</p>
            {manage && review.state !== "installed" && (
              <div className="flex flex-col gap-2">
                <label className="flex items-center gap-2 text-xs"><input type="checkbox" checked={accept} onChange={(e) => setAccept(e.target.checked)} /> I reviewed the permissions and tools this skill uses.</label>
                <Button disabled={!accept || !review.review.ok || install.isPending} onClick={() => install.mutate(review.key)}>{review.state === "update" ? "Install update" : "Install"}</Button>
              </div>
            )}
            {review.state === "installed" && <p className="text-xs">Installed. Run it from <Link className="text-primary hover:underline" href="/ai/settings?tab=skills">AI Skills</Link>.</p>}
          </>}
        </DialogContent>
      </Dialog>
      {importing && <ImportPackage onClose={() => setImporting(false)} />}
    </>
  )
}

function ImportPackage({ onClose }: { onClose: () => void }) {
  const qc = useQueryClient()
  const [text, setText] = useState("")
  const [info, setInfo] = useState<Inspection | null>(null)
  const [accept, setAccept] = useState(false)
  const pkg = () => JSON.parse(text) as Record<string, unknown>
  const inspect = useMutation({
    mutationFn: () => api<Inspection>("/skills/packages/inspect", { method: "POST", body: { package: pkg() } }),
    onSuccess: setInfo,
    onError: (e) => { setInfo(null); toastError(e) },
  })
  const install = useMutation({
    mutationFn: () => api("/skills/packages/install", { method: "POST", body: { package: pkg(), accept_permissions: true } }),
    onSuccess: () => { toast.success("Signed skill installed"); void qc.invalidateQueries({ queryKey: ["skills"] }); onClose() },
    onError: (e) => toastError(e),
  })
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-2xl">
        <DialogHeader><DialogTitle>Import a signed skill package</DialogTitle></DialogHeader>
        <p className="text-xs text-muted-foreground">Paste the package JSON (<code>{"{manifest, signature, key_id}"}</code>) produced with <code>vexora skill-sign</code>. Only packages signed by a trusted publisher can be installed.</p>
        <Textarea aria-label="Package JSON" rows={10} spellCheck={false} className="font-mono text-[11px]" value={text} onChange={(e) => { setText(e.target.value); setInfo(null) }} />
        <Button variant="outline" className="self-start" disabled={!text.trim() || inspect.isPending} onClick={() => { try { pkg(); inspect.mutate() } catch { toast.error("Not valid JSON") } }}>Verify signature &amp; review</Button>
        {info && <>
          <p className="text-xs">Signed by <span className="font-medium">{info.publisher}</span> <span className="font-mono text-subtle">({info.key_id})</span>; signature verified.</p>
          <ReviewSummary review={info.review} />
          <label className="flex items-center gap-2 text-xs"><input type="checkbox" checked={accept} onChange={(e) => setAccept(e.target.checked)} /> I reviewed the permissions and tools this skill uses.</label>
          <Button disabled={!accept || !info.review.ok || install.isPending} onClick={() => install.mutate()}>Install</Button>
        </>}
      </DialogContent>
    </Dialog>
  )
}

function Publishers() {
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ["skills", "publishers"], queryFn: () => api<Publisher[]>("/skills/publishers") })
  const [name, setName] = useState("")
  const [key, setKey] = useState("")
  const refresh = () => void qc.invalidateQueries({ queryKey: ["skills"] })
  const add = useMutation({
    mutationFn: () => api("/skills/publishers", { method: "POST", body: { name, public_key: key } }),
    onSuccess: () => { setName(""); setKey(""); toast.success("Publisher trusted"); refresh() },
    onError: (e) => toastError(e),
  })
  const revoke = useMutation({
    mutationFn: (id: string) => api(`/skills/publishers/${id}`, { method: "DELETE" }),
    onSuccess: () => { toast.success("Publisher revoked; its skills were disabled"); refresh() },
    onError: (e) => toastError(e),
  })
  return (
    <Panel title="Trusted publishers" description="Ed25519 public keys whose signed packages may be installed. Revoking a key disables its skills.">
      <ul className="mb-2 space-y-1 text-xs" data-testid="publishers">
        {q.data?.length === 0 && <li className="text-muted-foreground">None yet.</li>}
        {q.data?.map((p) => (
          <li key={p.id} className="flex items-center gap-2">
            <KeyRound className="size-3.5 text-subtle" /><span className="font-medium">{p.name}</span><span className="font-mono text-[10px] text-subtle">{p.key_id}</span>
            {p.revoked_at ? <Badge variant="planned">revoked {formatRelative(p.revoked_at)}</Badge>
              : <Button size="xs" variant="ghost" className="ml-auto" disabled={revoke.isPending} onClick={() => revoke.mutate(p.id)}>Revoke</Button>}
          </li>
        ))}
      </ul>
      <div className="flex flex-col gap-1.5">
        <Input aria-label="Publisher name" placeholder="Publisher name" className="h-8 text-xs" value={name} onChange={(e) => setName(e.target.value)} />
        <Input aria-label="Publisher public key" placeholder="Ed25519 public key (base64)" className="h-8 font-mono text-xs" value={key} onChange={(e) => setKey(e.target.value)} />
        <Button size="sm" variant="outline" className="self-start" disabled={name.trim().length < 2 || key.trim().length < 40 || add.isPending} onClick={() => add.mutate()}>Trust publisher</Button>
      </div>
    </Panel>
  )
}
