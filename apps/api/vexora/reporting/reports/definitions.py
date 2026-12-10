from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ReportType:
    key: str
    label: str
    description: str
    contents: tuple[str, ...]
    requires: frozenset[str]  # data permissions needed to generate AND download


REPORT_TYPES: dict[str, ReportType] = {
    t.key: t
    for t in (
        ReportType(
            "soc_operations",
            "SOC Operations Report",
            "Alerts, cases, incidents, investigations, attack graph, vulnerabilities, execution "
            "history, response actions and approvals for the selected period.",
            (
                "Alerts",
                "Cases",
                "Incidents",
                "Investigations",
                "Attack Graph",
                "Vulnerabilities",
                "Execution History",
                "Response Actions",
                "Approvals",
            ),
            frozenset({"ai.read"}),
        ),
        ReportType(
            "security_access",
            "Security & Access Report",
            "Platform access security: sign-ins, failures, lockouts, denied access, MFA "
            "coverage, privileged accounts and administrative changes.",
            (
                "Sign-in activity and failure reasons",
                "Lockouts and access denials",
                "MFA coverage and privileged accounts",
                "Administrative changes",
            ),
            frozenset({"audit.read", "users.read"}),
        ),
        ReportType(
            "audit_trail",
            "Audit Trail Report",
            "Chronological extract of the append-only audit log for compliance review.",
            ("Event counts by category and outcome", "Chronological audit entries"),
            frozenset({"audit.read"}),
        ),
    )
}

AUDIT_CATEGORIES = (
    "authentication",
    "authorization",
    "user_management",
    "role_management",
    "configuration",
    "orchestration",
    "operations",
    "reporting",
)

ACTION_LABELS = {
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


def action_label(action: str) -> str:
    return ACTION_LABELS.get(action, action)
