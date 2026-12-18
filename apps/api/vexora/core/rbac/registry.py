"""Permission and system-role registry: the single source of truth.

The database tables ``permissions``, ``roles`` (system rows) and
``role_permissions`` (for system roles) are synchronised from this module by
:func:`vexora.core.rbac.service.sync_registry`. ``docs/04-rbac-permission-matrix.md``
is checked against this file by ``tests/test_rbac_registry.py``.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class PermissionDef:
    code: str
    category: str
    description: str
    phase: int  # phase in which a backend route starts enforcing it


PERMISSIONS: tuple[PermissionDef, ...] = (
    PermissionDef("dashboard.read", "Dashboard", "View the SOC dashboard", 1),
    PermissionDef("alerts.read", "Alerts", "View alerts and AI triage", 1),
    PermissionDef("alerts.update", "Alerts", "Update alert status and notes", 2),
    PermissionDef("alerts.assign", "Alerts", "Assign alerts", 2),
    PermissionDef("alerts.close", "Alerts", "Close alerts / set disposition", 2),
    PermissionDef("incidents.read", "Incidents", "View incidents and cases", 6),
    PermissionDef("incidents.create", "Incidents", "Create or escalate to an incident", 6),
    PermissionDef("incidents.update", "Incidents", "Update incidents", 6),
    PermissionDef("incidents.assign", "Incidents", "Assign incidents", 6),
    PermissionDef("assets.read", "Assets", "View the asset inventory and asset history", 6),
    PermissionDef(
        "assets.manage",
        "Assets",
        "Add, edit, import and delete assets; set criticality and ownership",
        6,
    ),
    PermissionDef("investigation.read", "Investigation", "View investigations", 4),
    PermissionDef("investigation.execute", "Investigation", "Start or re-run AI investigations", 4),
    PermissionDef("attack_graph.read", "Attack graph", "View attack graphs", 5),
    PermissionDef("attack_graph.export", "Attack graph", "Export attack graphs", 5),
    PermissionDef("timeline.read", "Timeline", "View incident timelines", 5),
    PermissionDef("timeline.export", "Timeline", "Export incident timelines", 5),
    PermissionDef("threat_intel.read", "Threat intelligence", "View IOC intelligence", 6),
    PermissionDef(
        "brand_monitoring.manage",
        "Threat intelligence",
        "Manage monitored brands and re-check lookalike domains",
        6,
    ),
    PermissionDef("threat_hunting.execute", "Threat hunting", "Run threat hunting queries", 6),
    PermissionDef("vulnerabilities.read", "Vulnerabilities", "View vulnerability intelligence", 6),
    PermissionDef("detection.read", "Detection engineering", "View detection rules", 6),
    PermissionDef("detection.manage", "Detection engineering", "Create and modify rule drafts", 6),
    PermissionDef(
        "detection.approve",
        "Detection engineering",
        "Approve or reject detection rules written by someone else",
        6,
    ),
    PermissionDef(
        "detection.approve_own",
        "Detection engineering",
        "Approve own detection rules with a recorded justification (bypasses four-eyes)",
        6,
    ),
    PermissionDef("ai.read", "AI", "View orchestrator, agents, runs and schedules", 1),
    PermissionDef("ai.execute", "AI", "Submit analysis requests to the orchestrator", 1),
    PermissionDef("ai.manage", "AI", "Configure LLM providers and model routing", 3),
    PermissionDef("orchestrator.manage", "AI", "Cancel, pause and resume orchestration runs", 1),
    PermissionDef("agents.manage", "AI", "Enable/disable agents and change their limits", 1),
    PermissionDef(
        "ai.settings",
        "AI",
        "Open AI Settings and configure the AI team: copilot agents and their knowledge",
        3,
    ),
    PermissionDef(
        "operations.manage", "AI", "Create and change scheduled autonomous operations", 1
    ),
    PermissionDef("skills.read", "Skills", "View installed skills and the marketplace", 7),
    PermissionDef("skills.create", "Skills", "Author custom skills", 7),
    PermissionDef("skills.update", "Skills", "Update custom skills", 7),
    PermissionDef("skills.execute", "Skills", "Invoke skills manually", 7),
    PermissionDef("skills.manage", "Skills", "Install, enable and revoke skills", 7),
    PermissionDef("integrations.read", "Integrations", "View connectors and their health", 1),
    PermissionDef("integrations.create", "Integrations", "Add connectors", 1),
    PermissionDef(
        "integrations.update", "Integrations", "Modify connectors, rotate credentials", 1
    ),
    PermissionDef("integrations.delete", "Integrations", "Remove connectors", 1),
    PermissionDef("response.request", "Response", "Request a response action", 8),
    PermissionDef("response.approve", "Response", "Approve or reject response actions", 8),
    PermissionDef("response.execute", "Response", "Execute approved response actions", 8),
    PermissionDef(
        "response.approve_own",
        "Response",
        "Approve own response requests with a recorded justification (bypasses four-eyes)",
        8,
    ),
    PermissionDef("playbooks.read", "Playbooks", "View playbooks", 8),
    PermissionDef("playbooks.manage", "Playbooks", "Create and modify playbooks", 8),
    PermissionDef("reports.read", "Reporting", "View and download reports", 1),
    PermissionDef("reports.generate", "Reporting", "Generate PDF reports", 1),
    PermissionDef("users.read", "Administration", "View users", 1),
    PermissionDef(
        "users.manage", "Administration", "Create, modify and disable users; reset credentials", 1
    ),
    PermissionDef("roles.read", "Administration", "View roles and permissions", 1),
    PermissionDef("roles.manage", "Administration", "Create, modify and disable custom roles", 1),
    PermissionDef("settings.read", "Administration", "View platform settings", 1),
    PermissionDef("settings.manage", "Administration", "Change platform settings", 1),
    PermissionDef("audit.read", "Administration", "View audit logs", 1),
)

ALL_PERMISSION_CODES: frozenset[str] = frozenset(p.code for p in PERMISSIONS)

# Privileged permissions confer control over identity, configuration, code
# execution or response authority. The escalation guards (grant ceiling and
# target ceiling) are evaluated over this set: an actor may only hand out, or
# manage accounts holding, privileged permissions the actor holds as well.
# Read/analysis permissions are not privileged, so an Administrator can
# onboard SOC analysts without themselves holding SOC data access.
PRIVILEGED_PERMISSION_CODES: frozenset[str] = frozenset(
    {
        "users.manage",
        "roles.manage",
        "settings.manage",
        "integrations.create",
        "integrations.update",
        "integrations.delete",
        "ai.manage",
        "skills.create",
        "skills.update",
        "skills.manage",
        "detection.manage",
        "detection.approve",
        "detection.approve_own",
        "playbooks.manage",
        "agents.manage",
        "ai.settings",
        "operations.manage",
        "response.approve",
        "response.approve_own",
        "response.execute",
    }
)
assert PRIVILEGED_PERMISSION_CODES <= ALL_PERMISSION_CODES


@dataclass(frozen=True)
class RoleDef:
    key: str
    name: str
    description: str
    permissions: frozenset[str]


def _p(*codes: str) -> frozenset[str]:
    unknown = set(codes) - ALL_PERMISSION_CODES
    if unknown:
        raise ValueError(f"unknown permission codes: {sorted(unknown)}")
    return frozenset(codes)


SUPER_ADMIN = "super_admin"

SYSTEM_ROLES: tuple[RoleDef, ...] = (
    RoleDef(
        SUPER_ADMIN, "Super Admin", "Full platform-level administration.", ALL_PERMISSION_CODES
    ),
    RoleDef(
        "administrator",
        "Administrator",
        "User, role, configuration and integration administration. Holds no SOC data "
        "permissions itself, but can create and manage SOC users, so it is trusted like them.",
        _p(
            "dashboard.read",
            "reports.read",
            "reports.generate",
            "ai.read",
            "ai.manage",
            "ai.settings",
            "agents.manage",
            "skills.read",
            "skills.manage",
            "integrations.read",
            "integrations.create",
            "integrations.update",
            "integrations.delete",
            "users.read",
            "users.manage",
            "roles.read",
            "roles.manage",
            "settings.read",
            "settings.manage",
            "audit.read",
        ),
    ),
    RoleDef(
        "soc_manager",
        "SOC Manager",
        "SOC oversight, incident management, investigation review and approvals.",
        _p(
            "dashboard.read",
            "reports.read",
            "reports.generate",
            "alerts.read",
            "assets.read",
            "assets.manage",
            "alerts.update",
            "alerts.assign",
            "alerts.close",
            "incidents.read",
            "incidents.create",
            "incidents.update",
            "incidents.assign",
            "investigation.read",
            "investigation.execute",
            "attack_graph.read",
            "attack_graph.export",
            "timeline.read",
            "timeline.export",
            "threat_intel.read",
            "brand_monitoring.manage",
            "threat_hunting.execute",
            "vulnerabilities.read",
            "detection.read",
            "detection.approve",
            "ai.read",
            "ai.execute",
            "orchestrator.manage",
            "operations.manage",
            "skills.read",
            "integrations.read",
            "response.request",
            "response.approve",
            "playbooks.read",
            "users.read",
            "roles.read",
            "audit.read",
        ),
    ),
    RoleDef(
        "soc_analyst_l1",
        "SOC Analyst L1",
        "Alert review, AI triage review, investigation monitoring, notes and escalation.",
        _p(
            "dashboard.read",
            "reports.read",
            "alerts.read",
            "assets.read",
            "alerts.update",
            "incidents.read",
            "incidents.create",
            "investigation.read",
            "attack_graph.read",
            "timeline.read",
            "threat_intel.read",
            "vulnerabilities.read",
            "ai.read",
            "ai.execute",
            "skills.read",
        ),
    ),
    RoleDef(
        "soc_analyst_l2",
        "SOC Analyst L2",
        "Advanced investigation, evidence validation, incident handling and approvals.",
        _p(
            "dashboard.read",
            "reports.read",
            "reports.generate",
            "alerts.read",
            "assets.read",
            "alerts.update",
            "alerts.assign",
            "alerts.close",
            "incidents.read",
            "incidents.create",
            "incidents.update",
            "incidents.assign",
            "investigation.read",
            "investigation.execute",
            "attack_graph.read",
            "attack_graph.export",
            "timeline.read",
            "timeline.export",
            "threat_intel.read",
            "brand_monitoring.manage",
            "threat_hunting.execute",
            "vulnerabilities.read",
            "detection.read",
            "ai.read",
            "ai.execute",
            "orchestrator.manage",
            "skills.read",
            "skills.execute",
            "response.request",
            "response.approve",
            "playbooks.read",
        ),
    ),
    RoleDef(
        "threat_hunter",
        "Threat Hunter",
        "Threat hunting, hunting queries, investigation analysis and hunting reports.",
        _p(
            "dashboard.read",
            "reports.read",
            "alerts.read",
            "assets.read",
            "incidents.read",
            "investigation.read",
            "investigation.execute",
            "attack_graph.read",
            "attack_graph.export",
            "timeline.read",
            "timeline.export",
            "threat_intel.read",
            "brand_monitoring.manage",
            "threat_hunting.execute",
            "vulnerabilities.read",
            "detection.read",
            "ai.read",
            "ai.execute",
            "skills.read",
            "skills.execute",
        ),
    ),
    RoleDef(
        "incident_responder",
        "Incident Responder",
        "Response planning, approved execution and containment workflows.",
        _p(
            "dashboard.read",
            "reports.read",
            "alerts.read",
            "assets.read",
            "incidents.read",
            "incidents.create",
            "incidents.update",
            "investigation.read",
            "attack_graph.read",
            "timeline.read",
            "threat_intel.read",
            "vulnerabilities.read",
            "ai.read",
            "ai.execute",
            "skills.read",
            "response.request",
            "response.execute",
            "playbooks.read",
        ),
    ),
    RoleDef(
        "security_engineer",
        "Security Engineer",
        "SIEM integration, detection engineering and connector configuration.",
        _p(
            "dashboard.read",
            "reports.read",
            "alerts.read",
            "assets.read",
            "assets.manage",
            "threat_intel.read",
            "brand_monitoring.manage",
            "vulnerabilities.read",
            "detection.read",
            "detection.manage",
            "detection.approve",
            "ai.read",
            "ai.settings",
            "agents.manage",
            "operations.manage",
            "skills.read",
            "skills.create",
            "skills.update",
            "skills.execute",
            "integrations.read",
            "integrations.create",
            "integrations.update",
            "playbooks.read",
            "playbooks.manage",
            "settings.read",
        ),
    ),
    RoleDef(
        "auditor",
        "Auditor",
        "Read-only access to permitted operational and audit information.",
        _p(
            "dashboard.read",
            "reports.read",
            "reports.generate",
            "alerts.read",
            "assets.read",
            "incidents.read",
            "investigation.read",
            "attack_graph.read",
            "timeline.read",
            "ai.read",
            "integrations.read",
            "playbooks.read",
            "users.read",
            "roles.read",
            "settings.read",
            "audit.read",
        ),
    ),
    RoleDef(
        "viewer",
        "Viewer",
        "Read-only access to permitted dashboards and reports.",
        _p("dashboard.read"),
    ),
)

SYSTEM_ROLE_KEYS: frozenset[str] = frozenset(r.key for r in SYSTEM_ROLES)
