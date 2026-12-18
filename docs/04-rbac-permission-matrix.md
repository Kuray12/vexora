# 04 — RBAC Permission Matrix

The source of truth is `apps/api/vexora/core/rbac/registry.py`. This document is
generated from the same definitions and checked by
`tests/test_rbac_registry.py`, so the two cannot silently diverge.

**Enforced** = a backend route requires this permission today. The other
permissions exist so roles are stable from day one. The module they guard does
not exist yet, and the UI marks it *Planned*.

## Permissions

| Code | Category | Meaning | Enforced from |
|---|---|---|---|
| `dashboard.read` | Dashboard | View the SOC dashboard | **P1** |
| `alerts.read` | Alerts | View alerts and AI triage | **P2** |
| `alerts.update` | Alerts | Update alert status/notes | P2 |
| `alerts.assign` | Alerts | Assign alerts | P2 |
| `alerts.close` | Alerts | Close / set disposition | P2 |
| `incidents.read` | Incidents | View incidents and cases | P6 |
| `incidents.create` | Incidents | Create / escalate to incident | P6 |
| `incidents.update` | Incidents | Update incidents | P6 |
| `incidents.assign` | Incidents | Assign incidents | P6 |
| `assets.read` | Assets | View the asset inventory and asset history | P6 |
| `assets.manage` | Assets | Add, edit, import and delete assets; set criticality and ownership | P6 |
| `investigation.read` | Investigation | View investigations | P4 |
| `investigation.execute` | Investigation | Start / re-run AI investigation | P4 |
| `attack_graph.read` | Attack graph | View attack graphs | P5 |
| `attack_graph.export` | Attack graph | Export PNG/SVG/JSON | P5 |
| `timeline.read` | Timeline | View incident timelines | P5 |
| `timeline.export` | Timeline | Export timelines | P5 |
| `threat_intel.read` | Threat intel | View IOC intelligence | P6 |
| `brand_monitoring.manage` | Threat intel | Manage monitored brands and re-check lookalike domains | P6 |
| `threat_hunting.execute` | Threat hunting | Run hunting queries | P6 |
| `vulnerabilities.read` | Vulnerabilities | View vulnerability intelligence | P6 |
| `detection.read` | Detection | View detection rules | P6 |
| `detection.manage` | Detection | Create/modify rule drafts | P6 |
| `detection.approve` | Detection | Approve or reject rules written by someone else (four-eyes) | P6 |
| `detection.approve_own` | Detection | Approve own rules with a recorded justification (four-eyes bypass, audited) | P6 |
| `ai.read` | AI | View orchestrator, agents, runs and schedules | **V2-B** |
| `ai.execute` | AI | Submit analysis requests to the orchestrator | **V2-B** |
| `ai.manage` | AI | Configure LLM providers & model routing | P3 |
| `orchestrator.manage` | AI | Cancel, pause and resume orchestration runs | **V2-B** |
| `agents.manage` | AI | Enable/disable agents, change their limits | **V2-B** |
| `ai.settings` | AI | Open AI Settings; configure the copilot agents and their knowledge | P3 |
| `operations.manage` | AI | Create/change scheduled autonomous operations | **V2-B** |
| `skills.read` | Skills | View installed skills & marketplace | P7 |
| `skills.create` | Skills | Author custom skills | P7 |
| `skills.update` | Skills | Update custom skills | P7 |
| `skills.execute` | Skills | Invoke skills manually | P7 |
| `skills.manage` | Skills | Install/enable/revoke skills | P7 |
| `integrations.read` | Integrations | View connectors & health | **P2** |
| `integrations.create` | Integrations | Add connectors | **P2** |
| `integrations.update` | Integrations | Modify/rotate connector credentials | **P2** |
| `integrations.delete` | Integrations | Remove connectors | **P2** |
| `response.request` | Response | Request a response action | P8 |
| `response.approve` | Response | Approve/reject response actions | P8 |
| `response.execute` | Response | Execute approved actions | P8 |
| `response.approve_own` | Response | Approve own response requests with a recorded justification (four-eyes bypass, audited) | P8 |
| `playbooks.read` | Playbooks | View playbooks | P8 |
| `playbooks.manage` | Playbooks | Create/modify playbooks | P8 |
| `reports.read` | Reporting | View and download reports (per-type data permissions also apply) | **V2-B** |
| `reports.generate` | Reporting | Generate PDF reports | **V2-B** |
| `users.read` | Administration | View users | **P1** |
| `users.manage` | Administration | Create/modify/disable users, reset credentials | **P1** |
| `roles.read` | Administration | View roles & permissions | **P1** |
| `roles.manage` | Administration | Create/modify/disable custom roles | **P1** |
| `settings.read` | Administration | View platform settings | **P1** |
| `settings.manage` | Administration | Change platform settings | **P1** |
| `audit.read` | Administration | View audit logs | **P1** |

## Default role matrix

SA = Super Admin · ADM = Administrator · MGR = SOC Manager · L1/L2 = SOC Analyst ·
HUN = Threat Hunter · IR = Incident Responder · ENG = Security Engineer ·
AUD = Auditor · VIEW = Viewer

| Permission | SA | ADM | MGR | L1 | L2 | HUN | IR | ENG | AUD | VIEW |
|---|---|---|---|---|---|---|---|---|---|---|
| dashboard.read | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| alerts.read | ✓ | | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | |
| alerts.update | ✓ | | ✓ | ✓ | ✓ | | | | | |
| alerts.assign | ✓ | | ✓ | | ✓ | | | | | |
| alerts.close | ✓ | | ✓ | | ✓ | | | | | |
| incidents.read | ✓ | | ✓ | ✓ | ✓ | ✓ | ✓ | | ✓ | |
| incidents.create | ✓ | | ✓ | ✓ | ✓ | | ✓ | | | |
| incidents.update | ✓ | | ✓ | | ✓ | | ✓ | | | |
| incidents.assign | ✓ | | ✓ | | ✓ | | | | | |
| assets.read | ✓ | | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | |
| assets.manage | ✓ | | ✓ | | | | | ✓ | | |
| investigation.read | ✓ | | ✓ | ✓ | ✓ | ✓ | ✓ | | ✓ | |
| investigation.execute | ✓ | | ✓ | | ✓ | ✓ | | | | |
| attack_graph.read | ✓ | | ✓ | ✓ | ✓ | ✓ | ✓ | | ✓ | |
| attack_graph.export | ✓ | | ✓ | | ✓ | ✓ | | | | |
| timeline.read | ✓ | | ✓ | ✓ | ✓ | ✓ | ✓ | | ✓ | |
| timeline.export | ✓ | | ✓ | | ✓ | ✓ | | | | |
| threat_intel.read | ✓ | | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | | |
| brand_monitoring.manage | ✓ | | ✓ | | ✓ | ✓ | | ✓ | | |
| threat_hunting.execute | ✓ | | ✓ | | ✓ | ✓ | | | | |
| vulnerabilities.read | ✓ | | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | | |
| detection.read | ✓ | | ✓ | | ✓ | ✓ | | ✓ | | |
| detection.manage | ✓ | | | | | | | ✓ | | |
| detection.approve | ✓ | | ✓ | | | | | ✓ | | |
| detection.approve_own | ✓ | | | | | | | | | |
| ai.read | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | |
| ai.execute | ✓ | | ✓ | ✓ | ✓ | ✓ | ✓ | | | |
| ai.manage | ✓ | ✓ | | | | | | | | |
| orchestrator.manage | ✓ | | ✓ | | ✓ | | | | | |
| agents.manage | ✓ | ✓ | | | | | | ✓ | | |
| ai.settings | ✓ | ✓ | | | | | | ✓ | | |
| operations.manage | ✓ | | ✓ | | | | | ✓ | | |
| skills.read | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | | |
| skills.create | ✓ | | | | | | | ✓ | | |
| skills.update | ✓ | | | | | | | ✓ | | |
| skills.execute | ✓ | | | | ✓ | ✓ | | ✓ | | |
| skills.manage | ✓ | ✓ | | | | | | | | |
| integrations.read | ✓ | ✓ | ✓ | | | | | ✓ | ✓ | |
| integrations.create | ✓ | ✓ | | | | | | ✓ | | |
| integrations.update | ✓ | ✓ | | | | | | ✓ | | |
| integrations.delete | ✓ | ✓ | | | | | | | | |
| response.request | ✓ | | ✓ | | ✓ | | ✓ | | | |
| response.approve | ✓ | | ✓ | | ✓ | | | | | |
| response.execute | ✓ | | | | | | ✓ | | | |
| response.approve_own | ✓ | | | | | | | | | |
| playbooks.read | ✓ | | ✓ | | ✓ | | ✓ | ✓ | ✓ | |
| playbooks.manage | ✓ | | | | | | | ✓ | | |
| reports.read | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | |
| reports.generate | ✓ | ✓ | ✓ | | ✓ | | | | ✓ | |
| users.read | ✓ | ✓ | ✓ | | | | | | ✓ | |
| users.manage | ✓ | ✓ | | | | | | | | |
| roles.read | ✓ | ✓ | ✓ | | | | | | ✓ | |
| roles.manage | ✓ | ✓ | | | | | | | | |
| settings.read | ✓ | ✓ | | | | | | ✓ | ✓ | |
| settings.manage | ✓ | ✓ | | | | | | | | |
| audit.read | ✓ | ✓ | ✓ | | | | | | ✓ | |

Notes:

- **Administrator** has no SOC data permissions. Platform administration and
  security operations are deliberately separate. An organisation that wants
  both assigns two roles. This separation limits what the role reads by default;
  it is not a hard boundary: an Administrator can create and manage SOC users and
  roles with non-privileged SOC permissions (including for an account they control),
  so trust the role like those users. Privileged permissions stay behind the grant
  and target ceilings.
- **Separation of duties**: `response.request`, `response.approve` and
  `response.execute` are distinct permissions. The approval service rejects an
  approval by the requester, even when that user holds both permissions, unless
  the user holds `response.approve_own` (Super Admin only) and records a
  justification; that approval is audited as `response.self_approve`.

## Privileged permissions

These permissions confer control over identity, configuration, code execution
or response authority. The escalation guards below are evaluated over **this
set only**:

`users.manage` · `roles.manage` · `settings.manage` · `integrations.create` ·
`integrations.update` · `integrations.delete` · `ai.manage` · `skills.create` ·
`skills.update` · `skills.manage` · `detection.manage` · `detection.approve` · `detection.approve_own` · `playbooks.manage` ·
`agents.manage` · `ai.settings` · `operations.manage` ·
`response.approve` · `response.approve_own` · `response.execute`

*Why a subset?* A first implementation applied the ceiling to *all*
permissions. The tests showed that an Administrator, who deliberately has no SOC
data access, then could not assign even the *SOC Analyst L1* role, so the
Administrator could not perform its core onboarding duty. Restricting the
ceiling to privileged permissions keeps the important property: **nobody can
create, assign to, or take over an approver/executor account without holding
that authority**.

| Who can assign / manage accounts with this role | SA | ADM |
|---|---|---|
| Viewer, Auditor, SOC Analyst L1, Threat Hunter | ✓ | ✓ |
| SOC Manager, SOC Analyst L2 (`response.approve`) | ✓ | |
| Incident Responder (`response.execute`) | ✓ | |
| Security Engineer (`detection.manage`, `playbooks.manage`, `skills.create/update`) | ✓ | |
| Super Admin | ✓ | |

**Residual risk (accepted, documented):** an Administrator who can assign
non-privileged SOC roles could create an account with SOC *read* access and use
it. Every such action is audited (`user.create`, `user.roles_update`). An
organisation that requires strict administrator/data separation should keep
`users.manage` with Super Admins only.

## Escalation guards (enforced in Phase 1)

These rules are enforced in `apps/api/vexora/core/rbac/service.py` (guards)
and `core/identity/user_service.py`, and covered by tests.

1. **Grant ceiling**: an actor can only create or edit a role, or assign a
   role to a user, if every *privileged* permission involved is one the actor
   holds. An Administrator therefore cannot assign *Super Admin*, *SOC
   Manager*, *SOC Analyst L2*, *Incident Responder* or *Security Engineer*.
2. **Target ceiling**: an actor can manage a user (edit, disable, reset
   password, reset MFA, revoke sessions, unlock) only if the actor holds every
   *privileged* permission that user holds. An Administrator cannot take over a
   Super Admin or an approver account by resetting its password.
3. **No self-modification**: users cannot change their own roles or disable
   their own account.
4. **Last Super Admin**: the last active user holding `super_admin` cannot be
   disabled or have that role removed.
5. **System roles** cannot be edited, disabled or deleted. Custom roles with
   assigned users cannot be deleted; disable them or reassign the users first.
6. **Effective immediately**: permissions are resolved from the database on
   every request, so a role change applies to existing sessions at once.
