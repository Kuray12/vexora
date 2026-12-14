"use client"

import { keepPreviousData, useQuery } from "@tanstack/react-query"
import Link from "next/link"
import { useRouter, useSearchParams } from "next/navigation"
import { Plus, Search } from "lucide-react"
import { useState } from "react"

import { Pagination } from "@/components/common/pagination"
import { SecretDialog } from "@/components/common/secret-dialog"
import { PageHeader } from "@/components/layout/page-header"
import { CreateUserDialog } from "@/components/admin/users/create-user-dialog"
import { useRoles } from "@/components/admin/users/role-picker"
import { RoleChips, UserStatusBadges } from "@/components/admin/users/user-badges"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { EmptyState, ErrorState, LoadingState } from "@/components/ui/states"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { api } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import { formatDateTime, formatRelative } from "@/lib/format"
import { useDebounced } from "@/lib/hooks"
import type { Page, User } from "@/lib/types"

const PAGE_SIZE = 25

export function UsersView() {
  const { can } = useAuth()
  const router = useRouter()
  const [q, setQ] = useState("")
  const [status, setStatus] = useState("all")
  // Deep link from a role page: /admin/users?role=<id>
  const params = useSearchParams()
  const [roleId, setRoleId] = useState(() => params.get("role") ?? "all")
  const [page, setPage] = useState(1)
  const [createOpen, setCreateOpen] = useState(false)
  const [created, setCreated] = useState<{ user: User; password: string } | null>(null)
  const search = useDebounced(q)
  const roles = useRoles()
  const users = useQuery({
    queryKey: ["users", { search, status, roleId, page }],
    queryFn: () =>
      api<Page<User>>("/users", {
        query: {
          q: search,
          status: status === "all" ? undefined : status,
          role_id: roleId === "all" ? undefined : roleId,
          page,
          page_size: PAGE_SIZE,
        },
      }),
    placeholderData: keepPreviousData,
  })

  const filtersActive = search || status !== "all" || roleId !== "all"

  return (
    <>
      <PageHeader
        title="Users"
        description="Local accounts and their role assignments. Accounts are deactivated, never deleted, to preserve attribution."
        actions={can("users.manage") && (
          <Button onClick={() => setCreateOpen(true)}><Plus className="size-4" /> Create user</Button>
        )}
      />

      <div className="rounded-lg border bg-card">
        <div className="flex flex-col gap-2 border-b p-3 sm:flex-row sm:items-center">
          <div className="relative flex-1 sm:max-w-xs">
            <Search className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-subtle" aria-hidden />
            <Input aria-label="Search users" placeholder="Search name, e-mail, username" className="pl-8"
              value={q} onChange={(e) => { setQ(e.target.value); setPage(1) }} />
          </div>
          <Select value={status} onValueChange={(v) => { setStatus(v); setPage(1) }}>
            <SelectTrigger aria-label="Filter by status" className="sm:w-40"><SelectValue /></SelectTrigger>
            <SelectContent>
              <SelectItem value="all">All statuses</SelectItem>
              <SelectItem value="active">Active</SelectItem>
              <SelectItem value="disabled">Disabled</SelectItem>
              <SelectItem value="locked">Locked</SelectItem>
            </SelectContent>
          </Select>
          {roles.data && (
            <Select value={roleId} onValueChange={(v) => { setRoleId(v); setPage(1) }}>
              <SelectTrigger aria-label="Filter by role" className="sm:w-52"><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All roles</SelectItem>
                {roles.data.map((r) => <SelectItem key={r.id} value={r.id}>{r.name}</SelectItem>)}
              </SelectContent>
            </Select>
          )}
        </div>

        {users.isPending ? (
          <LoadingState />
        ) : users.isError ? (
          <ErrorState error={users.error} onRetry={() => void users.refetch()} />
        ) : users.data.items.length === 0 ? (
          <EmptyState title={filtersActive ? "No users match these filters" : "No users"} />
        ) : (
          <>
            {/* Desktop table */}
            <div className="hidden md:block">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>User</TableHead>
                    <TableHead>Username</TableHead>
                    <TableHead>Roles</TableHead>
                    <TableHead>Status</TableHead>
                    <TableHead className="text-right">Last sign-in</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {users.data.items.map((u) => (
                    <TableRow key={u.id} className="cursor-pointer" onClick={() => router.push(`/admin/users/${u.id}`)}>
                      <TableCell>
                        <Link href={`/admin/users/${u.id}`} className="font-medium hover:underline" onClick={(e) => e.stopPropagation()}>
                          {u.full_name}
                        </Link>
                        <div className="text-xs text-muted-foreground">{u.email}</div>
                      </TableCell>
                      <TableCell className="font-mono text-xs">{u.username}</TableCell>
                      <TableCell className="max-w-72"><RoleChips user={u} /></TableCell>
                      <TableCell><UserStatusBadges user={u} /></TableCell>
                      <TableCell className="text-right text-xs text-muted-foreground" title={formatDateTime(u.last_login_at)}>
                        {formatRelative(u.last_login_at)}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
            {/* Mobile list */}
            <ul className="divide-y md:hidden">
              {users.data.items.map((u) => (
                <li key={u.id}>
                  <Link href={`/admin/users/${u.id}`} className="flex flex-col gap-1.5 px-4 py-3 active:bg-muted">
                    <div className="flex items-center justify-between gap-2">
                      <span className="truncate font-medium">{u.full_name}</span>
                      <span className="shrink-0 text-[11px] text-subtle">{formatRelative(u.last_login_at)}</span>
                    </div>
                    <span className="truncate text-xs text-muted-foreground">{u.email}</span>
                    <UserStatusBadges user={u} />
                    <RoleChips user={u} />
                  </Link>
                </li>
              ))}
            </ul>
            <Pagination page={page} pageSize={PAGE_SIZE} total={users.data.total} onPage={setPage} />
          </>
        )}
      </div>

      {can("users.manage") && (
        <CreateUserDialog open={createOpen} onOpenChange={setCreateOpen}
          onCreated={(user, password) => setCreated({ user, password })} />
      )}
      <SecretDialog
        secret={created?.password ?? null}
        title="User created"
        subject={created?.user.email ?? ""}
        onClose={() => setCreated(null)}
      />
    </>
  )
}
