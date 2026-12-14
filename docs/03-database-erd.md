# 03 — Database ERD

PostgreSQL 17 is the system of record. All primary keys are UUID v4 except
`permissions.code` (a stable string identifier) and `system_settings.key`.
All timestamps are `timestamptz` stored in UTC. Migrations are managed by
Alembic (`apps/api/migrations`).

## Phase 1 schema

```mermaid
erDiagram
    users ||--o{ user_roles : "has"
    roles ||--o{ user_roles : "assigned via"
    roles ||--o{ role_permissions : "grants"
    permissions ||--o{ role_permissions : "granted by"
    users ||--o{ sessions : "owns"
    users |o--o{ users : "created_by"
    users |o--o{ system_settings : "updated_by"

    users {
        uuid id PK
        varchar email UK "lower-cased"
        varchar username UK "lower-cased"
        varchar full_name
        varchar password_hash "Argon2id; NULL for external IdP users"
        varchar auth_source "local | oidc | saml"
        bool is_active
        bool must_change_password
        int failed_login_count
        timestamptz locked_until
        timestamptz last_login_at
        timestamptz password_changed_at
        bool mfa_enabled
        text mfa_secret_encrypted "Fernet ciphertext"
        text mfa_pending_secret_encrypted "during enrolment"
        int mfa_last_used_step "TOTP replay protection"
        uuid created_by_id FK
        timestamptz created_at
        timestamptz updated_at
    }
    roles {
        uuid id PK
        varchar key UK "slug, e.g. soc_analyst_l1"
        varchar name UK
        text description
        bool is_system "system roles are read-only"
        bool is_active
        timestamptz created_at
        timestamptz updated_at
    }
    permissions {
        varchar code PK "e.g. users.manage"
        varchar category
        text description
    }
    role_permissions {
        uuid role_id PK,FK
        varchar permission_code PK,FK
    }
    user_roles {
        uuid user_id PK,FK
        uuid role_id PK,FK
        uuid assigned_by_id FK
        timestamptz assigned_at
    }
    sessions {
        uuid id PK
        uuid user_id FK
        char token_hash UK "SHA-256 of opaque token"
        char csrf_token_hash "SHA-256 of CSRF token"
        bool mfa_verified
        int mfa_failed_attempts
        bool remember_me
        inet ip_address
        varchar user_agent
        timestamptz created_at
        timestamptz last_seen_at
        timestamptz expires_at "absolute expiry"
        timestamptz revoked_at
        varchar revoked_reason
    }
    audit_logs {
        uuid id PK
        timestamptz occurred_at
        varchar category
        varchar action
        varchar outcome "success | failure | denied"
        uuid actor_user_id "no FK by design"
        varchar actor_label
        inet actor_ip
        varchar user_agent
        varchar request_id
        varchar resource_type
        varchar resource_id
        jsonb details
    }
    system_settings {
        varchar key PK
        jsonb value
        uuid updated_by_id FK
        timestamptz updated_at
    }
```

### Design decisions

| Decision | Reason |
|---|---|
| **Opaque server-side sessions** rather than JWT | Instant revocation (disable user, admin "revoke sessions", logout), idle timeout, and a visible session list. Only the SHA-256 hash of the token is stored, so a database leak does not yield usable cookies. |
| **`audit_logs.actor_user_id` has no foreign key** | The audit trail must outlive the rows it describes. `actor_label` (email at the time of the action) preserves readability. |
| **Audit log is append-only at the database layer** | Trigger `audit_logs_immutable` raises on `UPDATE` and `DELETE`, so application bugs or a compromised API role cannot rewrite history. Retention purging (future) will run through a dedicated, separately-privileged procedure. Tamper-*evidence* (hash chaining) is planned for P9. |
| **Authentication events live in `audit_logs`** (`category = 'authentication'`) | The master prompt lists `authentication_logs` as a table. A single append-only table with a category index provides the same queries without a second immutable store to protect. |
| **`configuration_changes` is folded into `audit_logs`** (`category = 'configuration'`) | Same reasoning. The `details` JSON holds `before`/`after` values. Secrets are never included. |
| **Permissions are defined in code and synced to the DB** | `vexora/core/rbac/registry.py` is the single source of truth. `vexora sync-rbac` (run by the compose `migrate` job right after `alembic upgrade head`, and by the test harness) upserts permissions and system roles, so the DB cannot drift from what the code enforces. |
| **System roles are read-only** | Defaults stay predictable across upgrades. Organisations customise by *cloning* a system role into a custom role. |
| **Users are deactivated, never hard-deleted** | Preserves attribution in investigations and audit logs. |
| **`inet` for IP addresses** | Native validation and range queries (`<<=`) for future investigations. |
| **No `tenant_id`** | Single-tenant by decision. |

### Indexes

| Table | Index |
|---|---|
| users | unique(`email`), unique(`username`) |
| sessions | unique(`token_hash`), (`user_id`, `revoked_at`) |
| user_roles | (`role_id`) |
| audit_logs | (`occurred_at` desc), (`category`, `occurred_at`), (`actor_user_id`), (`resource_type`, `resource_id`) |

## Planned domains (later phases)

The domains in master prompt §12 (integrations, SOC, correlation, attack graph,
timeline, threat intel, vulnerability, AI, skills, approval, SOAR) will each get
their ERD section in the phase that introduces them. Their tables will
reference `users.id` for attribution and write to `audit_logs`.
