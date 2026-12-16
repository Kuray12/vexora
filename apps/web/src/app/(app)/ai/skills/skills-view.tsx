"use client"

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import Link from "next/link"
import { FileUp, Plus, Store, Trash2 } from "lucide-react"
import { useState } from "react"
import { toast } from "sonner"

import { ConfirmDialog } from "@/components/common/confirm-dialog"
import { PageHeader } from "@/components/layout/page-header"
import { ReviewSummary, RunForm, RunResult } from "@/components/ai-intelligence/skills/skill-ui"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Panel } from "@/components/ui/panel"
import { EmptyState, ErrorState, LoadingState } from "@/components/ui/states"
import { Switch } from "@/components/ui/switch"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { Textarea } from "@/components/ui/textarea"
import { api } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import { formatRelative } from "@/lib/format"
import { toastError, useDebounced } from "@/lib/hooks"
import { SOURCE_LABEL, type InstalledSkill, type SkillReview, type SkillRun } from "@/lib/skills"
import type { Page } from "@/lib/types"
import { safeHref } from "@/lib/safe-href"

const TEMPLATE = {
  schema_version: 1,
  key: "acme.my-lookup",
  name: "My indicator lookup",
  version: "1.0.0",
  publisher: "Your SOC",
  description: "Looks an indicator up in threat intelligence and recent alerts.",
  inputs: { value: { type: "indicator", label: "Indicator" } },
  permissions: ["threat_intel.read", "alerts.read"],
  steps: [
    { id: "ti", tool: "ti.lookup", title: "Threat intelligence", with: { value: "{{ inputs.value }}" } },
    { id: "alerts", tool: "alerts.search", title: "Recent alerts", with: { value: "{{ inputs.value }}", hours: 72 } },
  ],
  output: { intel: "steps.ti", alerts: "steps.alerts" },
}

export function SkillsView() {
  const { can } = useAuth()
  const qc = useQueryClient()
  const skills = useQuery({ queryKey: ["skills"], queryFn: () => api<InstalledSkill[]>("/skills") })
  const runs = useQuery({ queryKey: ["skills", "runs"], queryFn: () => api<Page<SkillRun>>("/skills/runs", { query: { page_size: 20 } }) })
  const [running, setRunning] = useState<InstalledSkill | null>(null)
  const [viewRun, setViewRun] = useState<string | null>(null)
  const [editor, setEditor] = useState<{ id?: string; text: string } | null>(null)
  const [remove, setRemove] = useState<InstalledSkill | null>(null)
  const [importMd, setImportMd] = useState(false)
  const [assign, setAssign] = useState<InstalledSkill | null>(null)
  const refresh = () => void qc.invalidateQueries({ queryKey: ["skills"] })
  const toggle = useMutation({
    mutationFn: ({ id, enabled }: { id: string; enabled: boolean }) => api<{ warnings?: string[] }>(`/skills/${id}/enabled`, { method: "POST", body: { enabled } }),
    onSuccess: (r) => { for (const w of r.warnings ?? []) toast.warning(w); refresh() },
    onError: (e) => toastError(e),
  })
  const run = useQuery({ queryKey: ["skills", "run", viewRun], enabled: !!viewRun, queryFn: () => api<SkillRun>(`/skills/runs/${viewRun}`) })

  return (
    <>
      <PageHeader title="AI Skills"
        description="Reusable investigation workflows. A skill is a reviewed, versioned recipe of read-only VEXORA tools (threat intelligence, alerts, vulnerabilities, SIEM search, AI summary); it can never do more than the person running it is allowed to."
        actions={<div className="flex gap-2">
          {can("skills.read") && <Button variant="outline" asChild><Link href="/ai/settings?tab=marketplace"><Store className="size-4" /> Marketplace</Link></Button>}
          {can("skills.create") && <Button variant="outline" onClick={() => setImportMd(true)}><FileUp className="size-4" /> Import skill (skills.sh / GitHub / file)</Button>}
          {can("skills.create") && <Button onClick={() => setEditor({ text: JSON.stringify(TEMPLATE, null, 2) })}><Plus className="size-4" /> New custom skill</Button>}
        </div>} />
      <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_420px]">
        <div className="flex flex-col gap-3">
          {skills.isPending ? <LoadingState /> : skills.isError ? <ErrorState error={skills.error} /> : skills.data.length === 0 ? (
            <div className="rounded-lg border bg-card"><EmptyState title="No skills installed">Install VEXORA skills from the <Link className="text-primary hover:underline" href="/ai/settings?tab=marketplace">Marketplace</Link>.</EmptyState></div>
          ) : skills.data.map((s) => (
            <div key={s.id} className="rounded-lg border bg-card p-3" data-testid="installed-skill">
              <div className="flex flex-wrap items-start gap-3">
                {can("skills.manage") && <Switch aria-label={`${s.enabled ? "Disable" : "Enable"} ${s.name}`} checked={s.enabled} disabled={toggle.isPending} onCheckedChange={(v) => toggle.mutate({ id: s.id, enabled: v })} />}
                <div className="min-w-0 flex-1">
                  <p className="flex flex-wrap items-center gap-1.5 text-sm font-medium">{s.name}
                    <Badge variant="outline">{SOURCE_LABEL[s.source]}</Badge><span className="text-xs font-normal text-subtle">v{s.version} · {s.publisher}</span>
                    {!s.enabled && <Badge variant="planned">disabled</Badge>}
                    {s.runs_code && <Badge variant="warning" data-testid="runs-code">runs code in sandbox</Badge>}
                  </p>
                  <p className="text-xs text-muted-foreground">{s.description}</p>
                  <p className="mt-1 text-[11px] text-subtle">Steps: {s.steps.map((x) => x.title).join(" → ")}</p>
                  {s.instruction && (
                    <p className="mt-1 text-[11px]" data-testid="skill-agents">
                      <span className="text-subtle">Guides agents: </span>{s.agents.length ? s.agents.join(", ") : <span className="text-subtle">none</span>}
                      {can("skills.manage") && <Button size="xs" variant="ghost" onClick={() => setAssign(s)}>Change</Button>}
                    </p>
                  )}
                  {s.orchestrator && (
                    <p className="mt-1 text-[11px]" data-testid="skill-auto-agents">
                      <span className="text-subtle">Run by agents on alert entities: </span>
                      {s.orchestrator.runnable
                        ? <>{s.agents.length ? s.agents.join(", ") : <span className="text-subtle">none</span>}
                          {can("skills.manage") && <Button size="xs" variant="ghost" onClick={() => setAssign(s)}>Change</Button>}</>
                        : <span className="text-subtle">not possible ({s.orchestrator.reason})</span>}
                    </p>
                  )}
                  {s.provenance?.license && <p className="text-[11px] text-subtle">Licence: {s.provenance.license}{s.provenance.source_url && <> · <a className="text-primary hover:underline" href={safeHref(s.provenance.source_url)} target="_blank" rel="noreferrer noopener">source</a></>}</p>}
                </div>
                <div className="flex gap-1">
                  {can("skills.execute") && <Button size="sm" variant="outline" disabled={!s.enabled} onClick={() => setRunning(s)}>Run</Button>}
                  {s.source === "custom" && can("skills.update") && <Button size="sm" variant="ghost" onClick={async () => { const d = await api<InstalledSkill>(`/skills/${s.id}`); setEditor({ id: s.id, text: JSON.stringify(d.manifest, null, 2) }) }}>Edit</Button>}
                  {can("skills.manage") && <Button size="icon-sm" variant="ghost" aria-label={`Uninstall ${s.name}`} onClick={() => setRemove(s)}><Trash2 className="size-4" /></Button>}
                </div>
              </div>
            </div>
          ))}
        </div>
        <Panel title="Recent runs" bodyClassName="p-0">
          {runs.data?.items.length === 0 ? <p className="p-4 text-xs text-muted-foreground">No runs yet.</p> : (
            <Table>
              <TableHeader><TableRow><TableHead>Skill</TableHead><TableHead>Status</TableHead><TableHead>When</TableHead></TableRow></TableHeader>
              <TableBody>
                {runs.data?.items.map((r) => (
                  <TableRow key={r.id} className="cursor-pointer" onClick={() => setViewRun(r.id)}>
                    <TableCell className="text-xs"><span className="font-medium">{r.skill_name}</span>{r.triggered_by === "orchestrator" && <Badge variant="ai" className="ml-1 text-[10px]">agent</Badge>}<span className="block truncate font-mono text-[11px] text-subtle">{r.inputs ? Object.values(r.inputs).join(", ") : "inputs hidden"}</span></TableCell>
                    <TableCell><Badge variant={r.status === "succeeded" ? "success" : r.status === "partial" ? "warning" : "critical"}>{r.status}</Badge></TableCell>
                    <TableCell className="text-xs whitespace-nowrap">{formatRelative(r.started_at)}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </Panel>
      </div>

      <Dialog open={running !== null} onOpenChange={(o) => !o && setRunning(null)}>
        <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-3xl">
          <DialogHeader><DialogTitle>Run: {running?.name}</DialogTitle></DialogHeader>
          {running && <RunForm skill={running} onDone={() => void qc.invalidateQueries({ queryKey: ["skills", "runs"] })} />}
        </DialogContent>
      </Dialog>
      <Dialog open={viewRun !== null} onOpenChange={(o) => !o && setViewRun(null)}>
        <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-3xl">
          <DialogHeader><DialogTitle>Skill run</DialogTitle></DialogHeader>
          {run.data ? <>
            {run.data.redacted && <p className="text-xs text-muted-foreground">Inputs, step outputs and results are hidden: you did not start this run and lack a permission one of its tools used.</p>}
            <p className="text-xs text-subtle">Inputs: <span className="font-mono">{run.data.inputs ? JSON.stringify(run.data.inputs) : "hidden"}</span>{run.data.origin_alert_id && <> · <Link className="text-primary hover:underline" href={`/alerts/${run.data.origin_alert_id}`}>alert</Link></>}</p>
            <RunResult run={run.data} />
          </> : <LoadingState />}
        </DialogContent>
      </Dialog>
      {assign && <AssignAgents skill={assign} onClose={() => setAssign(null)} onDone={() => { setAssign(null); refresh() }} />}
      {importMd && <ImportSkillMd onClose={() => setImportMd(false)} onDone={() => { setImportMd(false); refresh() }} />}
      {editor && <SkillEditor initial={editor} onClose={() => setEditor(null)} onSaved={() => { setEditor(null); refresh() }} />}
      <ConfirmDialog open={remove !== null} onOpenChange={(o) => !o && setRemove(null)} title="Uninstall skill"
        description={`"${remove?.name}" is removed. Its past runs are kept.`} confirmLabel="Uninstall" destructive
        onConfirm={async () => { try { await api(`/skills/${remove!.id}`, { method: "DELETE" }); toast.success("Skill uninstalled"); refresh() } catch (e) { toastError(e) } setRemove(null) }} />
    </>
  )
}

function SkillEditor({ initial, onClose, onSaved }: { initial: { id?: string; text: string }; onClose: () => void; onSaved: () => void }) {
  const [text, setText] = useState(initial.text)
  const debounced = useDebounced(text, 500)
  let parsed: Record<string, unknown> | null = null
  let parseError: string | null = null
  try { parsed = JSON.parse(debounced) as Record<string, unknown> } catch (e) { parseError = e instanceof Error ? e.message : "invalid JSON" }
  const review = useQuery({
    queryKey: ["skills", "review", debounced], enabled: parsed !== null,
    queryFn: () => api<SkillReview>("/skills/review", { method: "POST", body: { manifest: parsed } }),
  })
  const save = useMutation({
    mutationFn: () => initial.id
      ? api(`/skills/${initial.id}/manifest`, { method: "PUT", body: { manifest: JSON.parse(text) } })
      : api("/skills/custom", { method: "POST", body: { manifest: JSON.parse(text) } }),
    onSuccess: () => { toast.success("Saved. An administrator must enable the skill before it can run."); onSaved() },
    onError: (e) => toastError(e),
  })
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="max-h-[92vh] overflow-y-auto sm:max-w-5xl">
        <DialogHeader><DialogTitle>{initial.id ? "Edit custom skill" : "New custom skill"}</DialogTitle></DialogHeader>
        <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_340px]">
          <Textarea aria-label="Skill manifest (JSON)" rows={28} spellCheck={false} className="font-mono text-[11px]" value={text} onChange={(e) => setText(e.target.value)} />
          <div className="space-y-3 text-xs">
            {parseError ? <p className="text-sev-critical">JSON: {parseError}</p> : review.data && <ReviewSummary review={review.data} />}
            <ToolList />
            <p className="text-subtle">Saving keeps the skill disabled until an administrator enables it; editing an enabled skill disables it again.</p>
            <Button disabled={!review.data?.ok || save.isPending} onClick={() => save.mutate()}>Save skill</Button>
          </div>
        </div>
      </DialogContent>
    </Dialog>
  )
}

interface SkillMdPreview {
  manifest: Record<string, unknown>
  front_matter: Record<string, unknown>
  body_preview: string
  references: string[]
  ignored: string[]
  license_text: string | null
  review: SkillReview
  evidence_tools: string[]
}
const EVIDENCE_LABEL: Record<string, string> = {
  "ti.lookup": "Threat intelligence match",
  "ti.ip_reputation": "IP reputation",
  "alerts.search": "Related alerts",
  "entity.profile": "Entity history",
  "vulns.asset": "Host vulnerabilities",
  "siem.find_value": "Search connected SIEMs",
}

function toBase64(buf: ArrayBuffer): string {
  let s = ""
  const bytes = new Uint8Array(buf)
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000))
  return btoa(s)
}

function ImportSkillMd({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const [payload, setPayload] = useState<{ filename: string; text?: string; zip_b64?: string } | null>(null)
  const [tools, setTools] = useState<string[]>(["ti.lookup", "alerts.search", "entity.profile"])
  const [preview, setPreview] = useState<SkillMdPreview | null>(null)
  const [accept, setAccept] = useState(false)
  const [mode, setMode] = useState<"link" | "file">("link")
  const [link, setLink] = useState("")
  const [repo, setRepo] = useState<{ repo: string; commit: string; skills: { path: string; name: string }[]; selected: string | null } | null>(null)
  const [path, setPath] = useState<string | null>(null)
  const [filter, setFilter] = useState("")
  const find = useMutation({
    mutationFn: () => api<NonNullable<typeof repo>>("/skills/import/remote/list", { method: "POST", body: { source: link } }),
    onSuccess: (r) => { setRepo(r); setPath(r.selected); setPreview(null) },
    onError: (e) => { setRepo(null); toastError(e) },
  })
  const remoteBody = { source: link, path, tools }
  async function pick(file: File | undefined) {
    setPreview(null)
    if (!file) return
    if (file.size > 2_000_000) { toast.error("The file is larger than 2 MB"); return }
    if (file.name.toLowerCase().endsWith(".zip")) setPayload({ filename: file.name, zip_b64: toBase64(await file.arrayBuffer()) })
    else setPayload({ filename: file.name, text: await file.text() })
  }
  const check = useMutation({
    mutationFn: () => mode === "link"
      ? api<SkillMdPreview>("/skills/import/remote/preview", { method: "POST", body: remoteBody })
      : api<SkillMdPreview>("/skills/import/skill-md/preview", { method: "POST", body: { ...payload, tools } }),
    onSuccess: (p) => { setPreview(p); setAccept(false) },
    onError: (e) => { setPreview(null); toastError(e) },
  })
  const save = useMutation({
    mutationFn: () => mode === "link"
      ? api("/skills/import/remote", { method: "POST", body: remoteBody })
      : api("/skills/import/skill-md", { method: "POST", body: { ...payload, tools } }),
    onSuccess: () => { toast.success("Imported. An administrator must enable it before it can run."); onDone() },
    onError: (e) => toastError(e),
  })
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="max-h-[92vh] overflow-y-auto sm:max-w-3xl">
        <DialogHeader><DialogTitle>Import a skill</DialogTitle></DialogHeader>
        <p className="text-xs text-muted-foreground">
          Public Agent Skills (SKILL.md, or a .zip with SKILL.md and reference files) become <span className="font-medium">instruction skills</span>:
          VEXORA gathers evidence with the read-only tools you pick, then the AI model follows the skill&apos;s instructions over that evidence.
          The model cannot run commands or call tools, and scripts in the package are never executed.
        </p>
        <div className="flex rounded-md border p-0.5 text-xs self-start" role="tablist">
          {([["link", "skills.sh / GitHub link"], ["file", "Upload file"]] as const).map(([k, l]) => (
            <button key={k} type="button" role="tab" aria-selected={mode === k} onClick={() => { setMode(k); setPreview(null) }}
              className={mode === k ? "rounded bg-secondary px-3 py-1 font-medium" : "rounded px-3 py-1 text-muted-foreground"}>{l}</button>
          ))}
        </div>
        {mode === "file" ? (
          <input aria-label="SKILL.md or .zip file" type="file" accept=".md,.markdown,.zip" className="text-xs" onChange={(e) => void pick(e.target.files?.[0])} />
        ) : (
          <div className="space-y-2 text-xs">
            <div className="flex gap-2">
              <Input aria-label="skills.sh or GitHub link" className="h-8 text-xs" placeholder="https://skills.sh/owner/repo/skill  ·  https://github.com/owner/repo  ·  owner/repo"
                value={link} onChange={(e) => { setLink(e.target.value); setRepo(null); setPreview(null) }} onKeyDown={(e) => { if (e.key === "Enter" && link.trim()) find.mutate() }} />
              <Button size="sm" variant="outline" className="h-8" disabled={link.trim().length < 3 || find.isPending} onClick={() => find.mutate()}>{find.isPending ? "Reading…" : "Find skills"}</Button>
            </div>
            <p className="text-subtle">VEXORA reads the repository on GitHub at its current commit (Markdown files and the licence only; scripts are never downloaded) and pins the import to that commit. Needs internet access from the server; otherwise download the skill folder as .zip and upload it.</p>
            {repo && (
              <div className="rounded-md border">
                <div className="flex items-center gap-2 border-b px-2 py-1.5">
                  <span className="font-mono">{repo.repo}</span><span className="font-mono text-subtle">@{repo.commit.slice(0, 10)}</span>
                  <span className="text-subtle">· {repo.skills.length} skill{repo.skills.length === 1 ? "" : "s"}</span>
                  <Input aria-label="Filter skills" className="ml-auto h-7 w-56 text-xs" placeholder="Filter (e.g. phishing, ransomware)…" value={filter} onChange={(e) => setFilter(e.target.value)} />
                </div>
                <ul className="max-h-52 overflow-y-auto py-1">
                  {repo.skills.filter((x) => !filter || x.name.toLowerCase().includes(filter.toLowerCase())).slice(0, 300).map((x) => (
                    <li key={x.path}><label className="flex cursor-pointer items-center gap-2 px-2 py-0.5 hover:bg-muted/50">
                      <input type="radio" name="remote-skill" checked={path === x.path} onChange={() => { setPath(x.path); setPreview(null) }} />
                      <span>{x.name}</span><span className="ml-auto truncate font-mono text-[10px] text-subtle">{x.path}</span>
                    </label></li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        )}
        <div className="text-xs">
          <p className="mb-1 font-medium">Evidence gathered before the AI analysis</p>
          <div className="flex flex-wrap gap-x-4 gap-y-1">
            {Object.entries(EVIDENCE_LABEL).map(([k, label]) => (
              <label key={k} className="flex items-center gap-1.5"><input type="checkbox" checked={tools.includes(k)}
                onChange={(e) => { setPreview(null); setTools(e.target.checked ? [...tools, k] : tools.filter((t) => t !== k)) }} />{label}</label>
            ))}
          </div>
        </div>
        <Button variant="outline" className="self-start" disabled={(mode === "file" ? !payload : !path) || check.isPending} onClick={() => check.mutate()}>{check.isPending ? "Reading…" : "Preview & review"}</Button>
        {preview && (
          <div className="space-y-3 text-xs" data-testid="skill-md-preview">
            <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5">
              <dt className="text-subtle">Name</dt><dd className="font-medium">{String(preview.front_matter.name)}</dd>
              <dt className="text-subtle">Description</dt><dd>{String(preview.front_matter.description)}</dd>
              <dt className="text-subtle">Licence</dt><dd>{String(preview.front_matter.license ?? "not stated")}</dd>
              {preview.references.length > 0 && <><dt className="text-subtle">References used</dt><dd className="font-mono">{preview.references.join(", ")}</dd></>}
              {preview.ignored.length > 0 && <><dt className="text-subtle">Ignored (never run)</dt><dd className="font-mono">{preview.ignored.join(", ")}</dd></>}
            </dl>
            {preview.license_text && <details><summary className="cursor-pointer text-subtle">Licence text</summary><pre className="mt-1 max-h-40 overflow-auto rounded-sm border bg-muted p-2 whitespace-pre-wrap">{preview.license_text}</pre></details>}
            <div><p className="mb-0.5 font-medium">Instructions the AI model will follow (read them)</p>
              <pre className="max-h-64 overflow-auto rounded-sm border bg-muted p-2 font-mono text-[11px] whitespace-pre-wrap">{preview.body_preview}</pre></div>
            <ReviewSummary review={preview.review} />
            <label className="flex items-center gap-2"><input type="checkbox" checked={accept} onChange={(e) => setAccept(e.target.checked)} /> I read the instructions and the licence allows our use.</label>
            <Button disabled={!accept || !preview.review.ok || save.isPending} onClick={() => save.mutate()}>Import (disabled until enabled)</Button>
          </div>
        )}
      </DialogContent>
    </Dialog>
  )
}

interface AgentOption { key: string; name: string; uses_skills_now: boolean }

function AssignAgents({ skill, onClose, onDone }: { skill: InstalledSkill; onClose: () => void; onDone: () => void }) {
  const agents = useQuery({ queryKey: ["skills", "agents"], queryFn: () => api<AgentOption[]>("/skills/agents") })
  const [chosen, setChosen] = useState<string[]>(skill.agents)
  const save = useMutation({
    mutationFn: () => api(`/skills/${skill.id}/agents`, { method: "PUT", body: { agents: chosen } }),
    onSuccess: () => { toast.success("Agent assignment saved"); onDone() },
    onError: (e) => toastError(e),
  })
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader><DialogTitle>{skill.instruction ? "Agents guided by" : "Agents that run"} {skill.name}</DialogTitle></DialogHeader>
        {skill.instruction
          ? <p className="text-xs text-muted-foreground">When enabled, this skill&apos;s methodology is added to the AI instructions of the chosen agents (at most 3 skills per call; specialised skills only for matching alert categories). It never changes what an agent may do.</p>
          : <p className="text-xs text-muted-foreground">When enabled, the chosen agents run this skill on an entity of the alert they process (at most 3 skills per step and 6 per orchestration run), and their AI analysis sees the results. Agents run as a system actor with read-only permissions only: no SIEM searches, AI steps or code steps{skill.orchestrator?.skipped_optional_tools.length ? ` (skipped here: ${skill.orchestrator.skipped_optional_tools.join(", ")})` : ""}.</p>}
        <ul className="space-y-1 text-xs">
          {agents.data?.filter((a) => skill.instruction || a.key !== "copilot").map((a) => (
            <li key={a.key}><label className="flex items-center gap-2">
              <input type="checkbox" checked={chosen.includes(a.key)} onChange={(e) => setChosen(e.target.checked ? [...chosen, a.key] : chosen.filter((k) => k !== a.key))} />
              {a.name}{!skill.instruction ? null : a.uses_skills_now ? <Badge variant="success">uses skills now</Badge> : <span className="text-subtle">(used once this agent runs on AI)</span>}
            </label></li>
          ))}
        </ul>
        <Button disabled={save.isPending} onClick={() => save.mutate()}>Save</Button>
      </DialogContent>
    </Dialog>
  )
}

interface ToolDef { name: string; title: string; description: string; permission: string; args: Record<string, string>; ai: boolean; siem: boolean; code?: boolean }

function ToolList() {
  const tools = useQuery({ queryKey: ["skills", "tools"], queryFn: () => api<ToolDef[]>("/skills/tools") })
  return (
    <details className="rounded-sm border p-2" data-testid="tool-list">
      <summary className="cursor-pointer font-medium">Tools a skill can use (read-only; code only in the sandbox runner)</summary>
      <ul className="mt-1.5 space-y-1.5">
        {tools.data?.map((t) => (
          <li key={t.name}><span className="font-mono font-medium">{t.name}</span> <span className="text-subtle">({t.permission}) args: {Object.keys(t.args).join(", ")}</span>
            <span className="block text-muted-foreground">{t.description}</span></li>
        ))}
      </ul>
    </details>
  )
}
