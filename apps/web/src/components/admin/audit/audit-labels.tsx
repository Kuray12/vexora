import { Badge } from "@/components/ui/badge"

const ACTION_LABELS: Record<string, string> = {
  "auth.login": "Sign-in",
  "auth.logout": "Sign-out",
  "auth.lockout": "Account locked",
  "auth.mfa_verify": "MFA verification",
  "auth.mfa_enable": "MFA enabled",
  "auth.mfa_disable": "MFA disabled",
  "auth.password_change": "Password changed",
  "session.revoke": "Session revoked",
  "user.create": "User created",
  "user.update": "User updated",
  "user.disable": "User disabled",
  "user.enable": "User enabled",
  "user.roles_update": "User roles changed",
  "user.password_reset": "Password reset by admin",
  "user.mfa_reset": "MFA reset by admin",
  "user.unlock": "Account unlocked",
  "user.sessions_revoke": "Sessions revoked by admin",
  "role.create": "Role created",
  "role.clone": "Role cloned",
  "role.update": "Role updated",
  "role.delete": "Role deleted",
  "settings.update": "Settings changed",
  "retention.purge": "Retention: data removed",
  "retention.skipped": "Retention skipped",
  "retention.case_alerts_closed": "Retention: alerts of removed cases closed",
  "access.denied": "Access denied",
  "orchestration.run_create": "Orchestration run created",
  "orchestration.run_cancel": "Orchestration run cancelled",
  "orchestration.run_pause": "Orchestration run paused",
  "orchestration.run_resume": "Orchestration run resumed",
  "agent.update": "Agent configuration changed",
  "schedule.create": "Schedule created",
  "schedule.update": "Schedule changed",
  "schedule.delete": "Schedule deleted",
  "schedule.run_now": "Schedule run manually",
  "report.generate": "Report generated",
  "report.download": "Report downloaded",
}

export function actionLabel(action: string): string {
  return ACTION_LABELS[action] ?? action
}

export function OutcomeBadge({ outcome }: { outcome: string }) {
  if (outcome === "success") return <Badge variant="success">success</Badge>
  if (outcome === "denied") return <Badge variant="critical">denied</Badge>
  return <Badge variant="high">{outcome}</Badge>
}

export const AUDIT_CATEGORIES = [
  "authentication",
  "authorization",
  "user_management",
  "role_management",
  "configuration",
  "orchestration",
  "operations",
  "reporting",
  "integrations",
  "alerts",
  "investigations",
  "incidents",
  "hunting",
  "threat_intel",
  "detection",
  "skills",
  "ai",
] as const
