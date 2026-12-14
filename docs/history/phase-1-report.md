# Phase 1 Report — Foundation

Date: 2026-11-18 · Environment: Windows 11, Docker Desktop 28.5, Python 3.13, Node 24

## Deliverable

*A working authenticated VEXORA application with functioning RBAC*: **met**.

## Implemented

| Area | What exists |
|---|---|
| Planning docs | 01–07 in `docs/` (architecture, repo structure, ERD, RBAC matrix, design system, auth design, dev environment) |
| Identity | Local accounts, Argon2id, opaque server-side sessions (idle + absolute expiry, remember-me), CSRF synchronizer token, per-IP/per-account rate limits, account lockout, enumeration-resistant errors, TOTP MFA (encrypted secret, replay protection, attempt limit, session rotation), forced password change, organisation-wide MFA enforcement, own-session management, IdP interface (no adapters) |
| RBAC | 44 permissions / 10 system roles from a code registry synced to the DB; custom roles (create, clone, edit, disable, delete-if-unused); backend `require_permission` on every route; escalation guards (privileged grant ceiling, target ceiling, no self-modification, last Super Admin) |
| Users | List (search, status/role filters, pagination), create with one-time temporary password, edit, role assignment, disable/enable (revokes sessions), reset password, reset MFA, unlock, revoke sessions |
| Audit | Append-only `audit_logs` (DB trigger blocks UPDATE/DELETE/TRUNCATE), secrets redacted, denied access logged, filterable viewer with detail panel |
| Settings | Organisation name; session, lockout, password and MFA policy with validation and before/after audit |
| Dashboard | Real platform metrics + recent security activity; SOC metrics explicitly reported as unavailable (no placeholder data) |
| UI | Design tokens (dark default + light), supplied logo (extracted, not redrawn), collapsible RBAC-filtered sidebar, breadcrumbs, page search, notification panel (honest empty state), user menu, responsive layouts (mobile sheet, stacked lists), planned-module pages with phase + prerequisites |
| Infrastructure | Docker Compose: gateway, web, api, one-shot migrate, postgres, redis; non-root images; health checks; env generator; no default credentials |

## Verification (all run on 2026-11-18)

| Check | Result |
|---|---|
| Backend tests (pytest, real PostgreSQL, migrations down→up each run) | **55 passed** |
| Ruff lint + format | clean |
| TypeScript `tsc --noEmit` + ESLint | clean |
| `next build` (production) | success |
| Playwright E2E against the full compose stack | **10 passed** |
| Manual: forged `X-Forwarded-For` via gateway | ignored; real peer IP recorded |
| Visual review (dark, light, collapsed, 390 px mobile) | no horizontal overflow; layout as specified |

## Decisions made during implementation

1. **Privileged grant ceiling.** A strict "subset of all permissions" ceiling
   was implemented first. The tests showed that it made the Administrator role
   unable to onboard SOC analysts. The ceiling now covers privileged
   permissions only (see `04-rbac-permission-matrix.md`, including the
   accepted residual risk).
2. **nginx gateway added.** Next.js rewrites forward a client-supplied
   `X-Forwarded-For` unchanged, which would allow IP spoofing in audit logs and
   rate limits. The gateway overwrites the header; the API trusts only the
   gateway's address.
3. **Per-IP login limit raised to 100 / 5 min.** Many analysts often share one
   NAT address. Per-account limits and lockout remain the primary
   brute-force controls.
4. **`cn` npm package replaced** by the local `clsx` + `tailwind-merge`
   helper to keep the dependency surface minimal.
5. **Auth events and configuration changes live in `audit_logs`** (category
   column) rather than separate tables.

## Known limitations / remaining work

| Item | Plan |
|---|---|
| OIDC / SAML / Keycloak adapters | Interface only. Needed before production pilots. |
| E-mail password reset, MFA recovery codes | Not implemented. Administrators reset credentials. |
| CSP allows `'unsafe-inline'` scripts | Move to a nonce-based CSP (requires dynamic rendering). |
| TLS | Not terminated by the dev gateway. Required, with `VEXORA_COOKIE_SECURE=true`, for any non-laptop deployment. |
| Audit tamper-*evidence* (hash chain), retention purge procedure | P9 |
| `VEXORA_SECRET_KEY` rotation procedure | P9 |
| No frontend unit tests (E2E only) | Add component tests as UI logic grows |
| Kubernetes / Helm, HA | P9 |
| Capacity figures | None claimed; to be measured |

## Phase 2 readiness

Phase 2 (SIEM integration framework, Wazuh first) may start. It requires
read-only API credentials for a Wazuh Manager/Indexer test instance (and later
Splunk, QRadar, Sentinel, Elastic) to validate connectors against real APIs.
Connectors will not be declared working without that validation.
