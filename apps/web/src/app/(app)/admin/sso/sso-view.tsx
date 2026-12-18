"use client"

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Copy, KeyRound, Loader2, Plus, Trash2, X } from "lucide-react"
import { useState, type FormEvent } from "react"
import { toast } from "sonner"

import { Field, FormError } from "@/components/auth/form-bits"
import { ConfirmDialog } from "@/components/common/confirm-dialog"
import { PageHeader } from "@/components/layout/page-header"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Panel } from "@/components/ui/panel"
import { EmptyState, ErrorState, LoadingState } from "@/components/ui/states"
import { Switch } from "@/components/ui/switch"
import { api, errorLines } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import { formatRelative } from "@/lib/format"
import { toastError } from "@/lib/hooks"
import type { Role } from "@/lib/types"

export interface IdentityProviderRow {
  id: string
  key: string
  display_name: string
  issuer: string
  client_id: string
  has_client_secret: boolean
  scopes: string
  enabled: boolean
  group_claim: string
  role_mapping: Record<string, string[]>
  sync_roles: boolean
  auto_create: boolean
  link_existing: boolean
  trust_idp_mfa: boolean
  trust_email: boolean
  mfa_acr_values: string[]
  allowed_domains: string[]
  last_test_at: string | null
  last_error: string | null
  redirect_uri: string
  linked_users: number
}

const KEY = ["identity-providers"]

// Mirrors PRIVILEGED_PERMISSION_CODES (apps/api/vexora/core/rbac/registry.py): configuring an
// identity provider needs all of them, because it decides who signs in as whom.
const PRIVILEGED = [
  "users.manage", "roles.manage", "settings.manage", "integrations.create", "integrations.update",
  "integrations.delete", "ai.manage", "ai.settings", "skills.create", "skills.update", "skills.manage",
  "detection.manage", "detection.approve", "detection.approve_own", "playbooks.manage",
  "agents.manage", "operations.manage", "response.approve", "response.approve_own", "response.execute",
]

export function SsoView() {
  const { permissions } = useAuth()
  const editable = PRIVILEGED.every((c) => permissions.has(c))
  const q = useQuery({ queryKey: KEY, queryFn: () => api<IdentityProviderRow[]>("/identity-providers") })
  const [editing, setEditing] = useState<IdentityProviderRow | "new" | null>(null)

  return (
    <>
      <PageHeader
        title="Single Sign-On"
        description="Sign in with your organisation's OpenID Connect provider (Keycloak, Microsoft Entra ID, Okta, Google Workspace, Authentik, …)."
        actions={editable && !editing ? <Button onClick={() => setEditing("new")}><Plus className="size-4" /> Add provider</Button> : undefined}
      />
      {editing && <ProviderForm row={editing === "new" ? null : editing} onClose={() => setEditing(null)} />}
      {q.isPending ? <LoadingState /> : q.isError ? <ErrorState error={q.error} onRetry={() => void q.refetch()} /> : q.data.length === 0 ? (
        !editing && <EmptyState title="No identity provider">Local accounts only. Add an OpenID Connect provider to offer single sign-on on the sign-in page.</EmptyState>
      ) : (
        <div className="grid gap-5 xl:grid-cols-2" data-testid="sso-providers">
          {q.data.map((p) => <ProviderCard key={p.id} p={p} editable={editable} onEdit={() => setEditing(p)} />)}
        </div>
      )}
      <p className="mt-5 max-w-3xl text-xs leading-relaxed text-muted-foreground">
        SAML-only identity providers can be connected through Keycloak (identity brokering), which then signs users in here
        with OpenID Connect. The callback URL uses the public URL from Integrations → Notifications when it is set.
      </p>
    </>
  )
}

function ProviderCard({ p, editable, onEdit }: { p: IdentityProviderRow; editable: boolean; onEdit: () => void }) {
  const qc = useQueryClient()
  const [confirmDelete, setConfirmDelete] = useState(false)
  const refresh = () => void qc.invalidateQueries({ queryKey: KEY })
  const test = useMutation({
    mutationFn: () => api<{ ok: boolean; error: string | null }>(`/identity-providers/${p.id}/test`, { method: "POST" }),
    onSuccess: (r) => { if (r.ok) toast.success("Discovery and signing keys OK"); else toast.error(r.error ?? "Test failed"); refresh() },
    onError: (e) => toastError(e),
  })
  const toggle = useMutation({
    mutationFn: (enabled: boolean) => api(`/identity-providers/${p.id}/enabled`, { method: "POST", body: { enabled } }),
    onSuccess: refresh,
    onError: (e) => { toastError(e); refresh() },
  })
  const remove = useMutation({
    mutationFn: () => api(`/identity-providers/${p.id}`, { method: "DELETE" }),
    onSuccess: () => { toast.success("Provider deleted"); refresh() },
    onError: (e) => toastError(e),
  })
  const mapped = Object.entries(p.role_mapping)
  return (
    <Panel
      title={<span className="flex items-center gap-2"><KeyRound className="size-4 text-primary" aria-hidden />{p.display_name}</span>}
      description={p.issuer}
      actions={
        <div className="flex items-center gap-2">
          {p.enabled ? <Badge variant="success">Enabled</Badge> : <Badge variant="outline">Disabled</Badge>}
          {editable && <Switch checked={p.enabled} disabled={toggle.isPending} aria-label={`Enable ${p.display_name}`} onCheckedChange={(v) => toggle.mutate(v)} />}
        </div>
      }
    >
      <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-[12.5px]">
        <dt className="text-muted-foreground">Redirect URI</dt>
        <dd className="flex min-w-0 items-center gap-1">
          <code className="truncate font-mono text-[11.5px]" data-testid="sso-redirect-uri">{p.redirect_uri}</code>
          <Button variant="ghost" size="icon-sm" aria-label="Copy redirect URI"
            onClick={() => navigator.clipboard?.writeText(p.redirect_uri).then(() => toast.success("Copied"))}>
            <Copy className="size-3.5" />
          </Button>
        </dd>
        <dt className="text-muted-foreground">Client ID</dt><dd className="font-mono text-[11.5px]">{p.client_id}{p.has_client_secret ? " · secret set" : " · public client (PKCE)"}</dd>
        <dt className="text-muted-foreground">Groups claim</dt><dd className="font-mono text-[11.5px]">{p.group_claim || "—"}</dd>
        <dt className="text-muted-foreground">Role mapping</dt>
        <dd>{mapped.length === 0 ? <span className="text-muted-foreground">none</span> : (
          <ul className="space-y-0.5">{mapped.map(([g, r]) => <li key={g}><span className="font-mono text-[11.5px]">{g}</span> → {r.join(", ")}</li>)}</ul>
        )}</dd>
        <dt className="text-muted-foreground">Accounts</dt>
        <dd>
          {p.linked_users} linked · {p.auto_create ? "created on first sign-in" : "existing accounts only"}
          {p.link_existing && " · links local accounts by e-mail"}
          {p.trust_email && " · trusts e-mail without email_verified"}
          {p.allowed_domains.length > 0 && ` · domains: ${p.allowed_domains.join(", ")}`}
        </dd>
        <dt className="text-muted-foreground">MFA</dt><dd>{p.trust_idp_mfa ? "Provider MFA accepted" : "VEXORA MFA still applies"}</dd>
        <dt className="text-muted-foreground">Last test</dt>
        <dd>{p.last_test_at ? formatRelative(p.last_test_at) : "never"}{p.last_error && <span className="block text-destructive">{p.last_error}</span>}</dd>
      </dl>
      {editable && (
        <div className="mt-4 flex flex-wrap gap-2">
          <Button variant="outline" size="sm" disabled={test.isPending} onClick={() => test.mutate()}>
            {test.isPending && <Loader2 className="size-3.5 animate-spin" />} Test connection
          </Button>
          <Button variant="outline" size="sm" onClick={onEdit}>Edit</Button>
          <Button variant="ghost" size="sm" className="ml-auto text-destructive" disabled={p.enabled} title={p.enabled ? "Disable it first" : undefined}
            onClick={() => setConfirmDelete(true)}>
            <Trash2 className="size-3.5" /> Delete
          </Button>
        </div>
      )}
      <ConfirmDialog open={confirmDelete} onOpenChange={setConfirmDelete} destructive title={`Delete ${p.display_name}?`}
        description="Linked users keep their VEXORA accounts but can no longer sign in with this provider."
        confirmLabel="Delete" onConfirm={async () => { await remove.mutateAsync() }} />
    </Panel>
  )
}

type MapRow = { group: string; role: string }

function ProviderForm({ row, onClose }: { row: IdentityProviderRow | null; onClose: () => void }) {
  const qc = useQueryClient()
  const roles = useQuery({ queryKey: ["roles"], queryFn: () => api<Role[]>("/roles") })
  const [f, setF] = useState({
    key: row?.key ?? "",
    display_name: row?.display_name ?? "",
    issuer: row?.issuer ?? "",
    client_id: row?.client_id ?? "",
    client_secret: "",
    scopes: row?.scopes ?? "openid email profile",
    group_claim: row?.group_claim ?? "groups",
    sync_roles: row?.sync_roles ?? true,
    auto_create: row?.auto_create ?? false,
    link_existing: row?.link_existing ?? false,
    trust_idp_mfa: row?.trust_idp_mfa ?? false,
    trust_email: row?.trust_email ?? false,
    mfa_acr_values: (row?.mfa_acr_values ?? []).join(", "),
    allowed_domains: (row?.allowed_domains ?? []).join(", "),
  })
  const [map, setMap] = useState<MapRow[]>(
    Object.entries(row?.role_mapping ?? {}).flatMap(([group, rs]) => rs.map((role) => ({ group, role }))),
  )
  const [clearSecret, setClearSecret] = useState(false)
  const [errors, setErrors] = useState<string[] | null>(null)
  const [busy, setBusy] = useState(false)
  const set = (k: keyof typeof f, v: string | boolean) => setF((x) => ({ ...x, [k]: v }))

  async function submit(e: FormEvent) {
    e.preventDefault()
    setBusy(true)
    setErrors(null)
    const role_mapping: Record<string, string[]> = {}
    for (const m of map) {
      if (!m.group.trim() || !m.role) continue
      role_mapping[m.group.trim()] = [...(role_mapping[m.group.trim()] ?? []), m.role]
    }
    const body: Record<string, unknown> = {
      display_name: f.display_name, issuer: f.issuer, client_id: f.client_id, scopes: f.scopes,
      group_claim: f.group_claim, sync_roles: f.sync_roles, auto_create: f.auto_create,
      link_existing: f.link_existing, trust_idp_mfa: f.trust_idp_mfa, trust_email: f.trust_email, role_mapping,
      mfa_acr_values: f.mfa_acr_values.split(/[\s,;]+/).filter(Boolean),
      allowed_domains: f.allowed_domains.split(/[\s,;]+/).filter(Boolean),
    }
    if (!row) body.key = f.key
    if (f.client_secret) body.client_secret = f.client_secret
    else if (clearSecret) body.client_secret = ""
    try {
      await api(row ? `/identity-providers/${row.id}` : "/identity-providers", { method: row ? "PATCH" : "POST", body })
      toast.success(row ? "Provider saved" : "Provider added: test it, then enable it")
      void qc.invalidateQueries({ queryKey: KEY })
      onClose()
    } catch (err) {
      setErrors(errorLines(err))
    } finally {
      setBusy(false)
    }
  }

  const assignable = (roles.data ?? []).filter((r) => r.key !== "super_admin" && r.is_active)
  return (
    <Panel title={row ? `Edit ${row.display_name}` : "Add an OpenID Connect provider"} className="mb-5"
      actions={<Button variant="ghost" size="icon-sm" aria-label="Close" onClick={onClose}><X className="size-4" /></Button>}>
      <form onSubmit={submit} className="flex flex-col gap-5" data-testid="sso-form">
        <div className="grid gap-4 md:grid-cols-2">
          <Field id="idp-name" label="Button label"><Input id="idp-name" required maxLength={80} placeholder="Company SSO" value={f.display_name} onChange={(e) => set("display_name", e.target.value)} /></Field>
          <Field id="idp-key" label="Key" hint="Part of the redirect URI; cannot be changed later.">
            <Input id="idp-key" required disabled={!!row} pattern="[a-z0-9][a-z0-9-]{1,38}[a-z0-9]" placeholder="keycloak" value={f.key} onChange={(e) => set("key", e.target.value.toLowerCase())} />
          </Field>
          <Field id="idp-issuer" label="Issuer URL" hint="https only, e.g. https://sso.example.com/realms/soc or https://login.microsoftonline.com/<tenant>/v2.0">
            <Input id="idp-issuer" required type="url" value={f.issuer} onChange={(e) => set("issuer", e.target.value)} />
          </Field>
          <Field id="idp-client" label="Client ID"><Input id="idp-client" required value={f.client_id} onChange={(e) => set("client_id", e.target.value)} /></Field>
          <Field id="idp-secret" label="Client secret" hint={row?.has_client_secret ? "Leave empty to keep the stored secret." : "Optional for public clients (PKCE is always used)."}>
            <Input id="idp-secret" type="password" autoComplete="new-password" value={f.client_secret} onChange={(e) => set("client_secret", e.target.value)}
              placeholder={row?.has_client_secret ? "•••••••• (stored, encrypted)" : ""} />
            {row?.has_client_secret && (
              <label className="mt-1 flex items-center gap-2 text-xs text-muted-foreground">
                <input type="checkbox" checked={clearSecret} onChange={(e) => setClearSecret(e.target.checked)} /> Remove the stored secret
              </label>
            )}
          </Field>
          <Field id="idp-scopes" label="Scopes"><Input id="idp-scopes" value={f.scopes} onChange={(e) => set("scopes", e.target.value)} /></Field>
          <Field id="idp-claim" label="Groups claim" hint="Keycloak realm roles: realm_access.roles · Entra ID: groups (object IDs) or roles">
            <Input id="idp-claim" value={f.group_claim} onChange={(e) => set("group_claim", e.target.value)} />
          </Field>
          <Field id="idp-domains" label="Allowed e-mail domains" hint="Comma-separated; empty allows any domain the provider vouches for.">
            <Input id="idp-domains" placeholder="example.com" value={f.allowed_domains} onChange={(e) => set("allowed_domains", e.target.value)} />
          </Field>
        </div>

        <div>
          <p className="text-[13px] font-medium">Group → role mapping</p>
          <p className="mb-2 text-xs text-muted-foreground">Users get the VEXORA roles mapped to their groups. Super Admin can only be granted inside VEXORA.</p>
          <div className="flex flex-col gap-2" data-testid="sso-mapping">
            {map.map((m, i) => (
              <div key={i} className="flex gap-2">
                <Input aria-label="Group" placeholder="group name or ID" value={m.group}
                  onChange={(e) => setMap(map.map((x, j) => (j === i ? { ...x, group: e.target.value } : x)))} />
                <select aria-label="Role" className="h-9 min-w-48 rounded-md border bg-background px-2 text-sm" value={m.role}
                  onChange={(e) => setMap(map.map((x, j) => (j === i ? { ...x, role: e.target.value } : x)))}>
                  <option value="">Choose a role…</option>
                  {assignable.map((r) => <option key={r.key} value={r.key}>{r.name}</option>)}
                </select>
                <Button type="button" variant="ghost" size="icon" aria-label="Remove mapping" onClick={() => setMap(map.filter((_, j) => j !== i))}><X className="size-4" /></Button>
              </div>
            ))}
            <Button type="button" variant="outline" size="sm" className="self-start" onClick={() => setMap([...map, { group: "", role: "" }])}>
              <Plus className="size-3.5" /> Add mapping
            </Button>
          </div>
        </div>

        <div className="grid gap-3 md:grid-cols-2">
          <Toggle label="Sync roles on every sign-in" hint="Mapped roles are granted or removed to match the user's groups." checked={f.sync_roles} onChange={(v) => set("sync_roles", v)} />
          <Toggle label="Create accounts on first sign-in" hint="Otherwise an administrator creates the account first." checked={f.auto_create} onChange={(v) => set("auto_create", v)} />
          <Toggle label="Link local accounts with the same e-mail" hint="The local account becomes an SSO account and its password is removed. Only for providers whose e-mail addresses you trust." checked={f.link_existing} onChange={(v) => set("link_existing", v)} />
          <Toggle label="Accept the provider's MFA" hint="When the provider reports MFA (an MFA method in amr, or an exact MFA acr value), VEXORA does not ask for its own code." checked={f.trust_idp_mfa} onChange={(v) => set("trust_idp_mfa", v)} />
          <Toggle label="Trust e-mail addresses from this provider" checked={f.trust_email} onChange={(v) => set("trust_email", v)}
            hint="For providers that never send email_verified (Microsoft Entra ID). An address without that claim then counts as verified for matching and account creation; an explicit email_verified: false never does. Accounts with privileged permissions are never matched this way." />
        </div>
        {f.trust_email && (
          <p role="alert" className="rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive" data-testid="sso-trust-email-warning">
            Only turn this on if the provider guarantees that users cannot choose or change their e-mail address (for example a
            single-tenant Entra ID where addresses are assigned by your administrators). Anyone who can set an arbitrary address at
            the provider could otherwise sign in as the VEXORA user with that address. Combine it with allowed e-mail domains.
          </p>
        )}
        {f.trust_idp_mfa && (
          <Field id="idp-acr" label="Additional MFA acr values" hint="Optional, comma-separated, matched exactly (e.g. a Keycloak level of authentication). Standard MFA acr values and amr methods are always recognised.">
            <Input id="idp-acr" value={f.mfa_acr_values} onChange={(e) => set("mfa_acr_values", e.target.value)} />
          </Field>
        )}
        <FormError lines={errors} />
        <div className="flex justify-end gap-2">
          <Button type="button" variant="outline" onClick={onClose}>Cancel</Button>
          <Button type="submit" disabled={busy}>{busy && <Loader2 className="size-4 animate-spin" />} {row ? "Save" : "Add provider"}</Button>
        </div>
      </form>
    </Panel>
  )
}

function Toggle({ label, hint, checked, onChange }: { label: string; hint: string; checked: boolean; onChange: (v: boolean) => void }) {
  return (
    <div className="flex items-start justify-between gap-3 rounded-md border px-3 py-2.5">
      <div>
        <p className="text-[13px] font-medium">{label}</p>
        <p className="mt-0.5 text-xs text-muted-foreground">{hint}</p>
      </div>
      <Switch checked={checked} aria-label={label} onCheckedChange={onChange} />
    </div>
  )
}
