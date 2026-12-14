import { Badge } from "@/components/ui/badge"
import type { User } from "@/lib/types"

export function UserStatusBadges({ user }: { user: User }) {
  return (
    <span className="inline-flex flex-wrap gap-1">
      {!user.is_active ? (
        <Badge variant="info">Disabled</Badge>
      ) : user.is_locked ? (
        <Badge variant="high">Locked</Badge>
      ) : (
        <Badge variant="success">Active</Badge>
      )}
      {user.must_change_password && user.is_active && <Badge variant="warning">Password change pending</Badge>}
      {user.mfa_enabled ? <Badge variant="outline">MFA</Badge> : <Badge variant="planned">No MFA</Badge>}
    </span>
  )
}

export function RoleChips({ user }: { user: User }) {
  if (user.roles.length === 0) return <span className="text-xs text-subtle">No roles</span>
  return (
    <span className="inline-flex flex-wrap gap-1">
      {user.roles.map((r) => (
        <Badge key={r.id} variant="secondary" className={r.is_active ? "" : "line-through opacity-60"}
          title={r.is_active ? undefined : "Role is disabled"}>
          {r.name}
        </Badge>
      ))}
    </span>
  )
}
