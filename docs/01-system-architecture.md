# 01 — System Architecture

VEXORA AI-CARES CIT is an AI-assisted SOC Analyst L1 platform that sits on top
of an organisation's existing SIEM and security tooling. This document fixes the
architecture that every phase builds on. It describes the **target** system and
marks clearly which parts exist today.

> Status legend: **[P1]** implemented in Phase 1 · **[Pn]** planned for phase *n*.

## 1. Architectural principles

| Principle | Consequence in the codebase |
|---|---|
| Single-tenant | One installation = one organisation. No `tenant_id` columns, no tenant switching. Organisation identity is a row in `system_settings`. Module boundaries are kept clean so tenancy can be added in a future major version. |
| Modular monolith | One FastAPI application with internal modules (`vexora.core.*`, `vexora.modules.*`). Long-running work moves to workers that import the same packages, not to separate services. |
| Evidence first | Nothing the UI shows as security intelligence may exist without a stored source reference. Phase 1 shows *no* SOC metrics because no data source exists yet; the UI says so. |
| Backend-enforced authorization | Every route declares its permission through a FastAPI dependency. The frontend hides what the user cannot do, but this is cosmetic only. |
| Human control | Disruptive actions (SOAR, Phase 8) require approval bound to an exact payload. The permission model already separates `response.request` / `response.approve` / `response.execute`. |
| Minimal infrastructure | A dependency is added only when a phase needs it. Phase 1 needs PostgreSQL and Redis only. |
| Same codebase, two profiles | On-prem and hybrid differ only in configuration (which external endpoints are allowed), never in code paths. |

## 2. Logical architecture (target)

```mermaid
flowchart LR
    subgraph Client["Analyst browser"]
        UI["VEXORA Web<br/>Next.js"]
    end

    subgraph Platform["VEXORA installation (client environment)"]
        WEB["Web server<br/>Next.js (SSR + /api proxy)"]
        API["VEXORA API<br/>FastAPI modular monolith"]
        subgraph Workers["Workers [P2+]"]
            ING["SIEM ingestion"]
            COR["Event correlation"]
            AIO["AI orchestrator<br/>LangGraph"]
            SKR["Skill runtime<br/>(sandboxed)"]
        end
        PG[("PostgreSQL<br/>+ pgvector")]
        RD[("Redis")]
        OS[("OpenSearch [P2]")]
        MQ[["RabbitMQ [P2]"]]
        S3[("S3-compatible storage [P6/P9]")]
        LLM["Local LLM<br/>Ollama / vLLM [P3]"]
    end

    subgraph External["External (hybrid, policy-gated)"]
        SIEM["SIEMs<br/>Wazuh · Splunk · QRadar · Sentinel · Elastic"]
        TI["Threat intel APIs"]
        CLLM["Cloud LLM providers"]
        IDP["IdP (OIDC / SAML / Keycloak)"]
    end

    UI --> WEB --> API
    API --> PG
    API --> RD
    API -. enqueue .-> MQ --> Workers
    ING --> SIEM
    ING --> OS
    COR --> PG
    COR --> OS
    AIO --> LLM
    AIO -. outbound data policy .-> CLLM
    AIO -. outbound data policy .-> TI
    API -. SSO [P1 interface only] .-> IDP
    Workers --> PG
    API --> S3
```

### Components

| Component | Responsibility | Status |
|---|---|---|
| **VEXORA Web** | Next.js App Router UI. Proxies `/api/*` to the API so session cookies stay first-party. | P1 |
| **VEXORA API** | REST under `/api/v1`, authentication, RBAC, audit, settings, and the business modules. | P1 core |
| **Identity** (`vexora.core.identity`) | Local accounts, Argon2id password hashing, server-side sessions, TOTP MFA, lockout. IdP abstraction for OIDC/SAML. | P1 (local + MFA); IdP P1 interface, adapters later |
| **RBAC** (`vexora.core.rbac`) | Permission registry (code), roles, assignment, escalation guards. | P1 |
| **Audit** (`vexora.core.audit`) | Append-only audit log enforced by a database trigger. | P1 |
| **Settings** (`vexora.core.settings`) | Typed organisation and security policy settings. | P1 |
| **Dashboard** (`vexora.reporting.dashboard`) | Aggregations over real data only. | P1 (platform metrics); SOC metrics P2+ |
| **SIEM connectors** | Common `SIEMConnector` interface + vendor adapters, cursor-based sync. | P2 |
| **Event normalisation** | VEXORA canonical event schema (OCSF-referenced), raw reference preserved. | P2 |
| **Correlation / Attack graph / Timeline** | Rule + temporal + entity correlation; PostgreSQL node/edge tables. | P5 |
| **Model gateway & agents** | Provider abstraction, per-agent routing, structured output validation. | P3–P4 |
| **Skills runtime** | Declarative skills (manifests over read-only VEXORA tools), Ed25519-signed packages, static security review (P7, delivered). Code-execution skills in an isolated sandbox runtime: planned. | P7 |
| **SOAR** | Approval-bound response actions with idempotency. | P8 |

## 3. Request path and trust boundaries

```mermaid
sequenceDiagram
    participant B as Browser
    participant W as Next.js (web)
    participant A as FastAPI (api)
    participant P as PostgreSQL
    participant R as Redis

    B->>W: GET /dashboard (cookie: vexora_session)
    W->>W: middleware: cookie present? else redirect /login
    W-->>B: HTML shell
    B->>W: GET /api/v1/auth/me
    W->>A: proxied (same cookies, X-Forwarded-For)
    A->>P: lookup session by SHA-256(token), check idle/absolute expiry
    A->>P: load user, roles, permissions
    A-->>B: user + effective permissions
    B->>W: POST /api/v1/users (X-CSRF-Token)
    W->>A: proxied
    A->>A: require_permission("users.manage") + CSRF check
    A->>R: rate-limit counters (login only)
    A->>P: write user + audit_logs in one transaction
```

Trust boundaries:

1. **Browser → web**: untrusted. Middleware only does a cheap cookie-presence redirect; it is *not* an authorization layer.
2. **Web → API**: the API trusts nothing from the web tier except `X-Forwarded-For`, and only when `VEXORA_TRUSTED_PROXIES` lists the web tier address.
3. **API → data stores**: private network only. In the development compose file, PostgreSQL and Redis bind to `127.0.0.1`.
4. **[P2+] SIEM/TI/LLM content**: always treated as untrusted data, never as instructions (see master prompt §19).

## 4. Backend structure

```
apps/api/vexora/
├── main.py              app factory: middleware, routers, error handlers
├── config.py            pydantic-settings; all configuration from env
├── db/                  async engine, session, declarative base, mixins
├── api/                 cross-cutting HTTP concerns: errors, middleware, pagination, health
├── core/
│   ├── security/        passwords (Argon2id), tokens, encryption (Fernet), rate limiter
│   ├── identity/        users, sessions, auth flows, MFA, IdP abstraction
│   ├── rbac/            permission registry, roles, guards, FastAPI dependencies
│   ├── audit/           append-only audit log + query API
│   └── settings/        organisation & security policy settings
├── modules/
│   └── dashboard/       aggregations (more modules join here per phase)
└── cli.py               operator commands (bootstrap admin, sync permissions)
```

Rules:

- Route handlers only parse input, call a **service**, and shape output. Business rules live in services.
- Services receive an `AsyncSession` and an `Actor` (who is acting, from where). Every state change writes an audit record **in the same transaction**, so either both commit or neither does.
- Modules import from `core`, never from each other's internals. When modules need to share, they share a service interface.

## 5. Data stores

| Store | Used for | Phase |
|---|---|---|
| PostgreSQL 17 (pgvector image) | All relational state. pgvector extension enabled when RAG lands. | P1 |
| Redis 7 | Login rate-limit counters. Later: caching and short-lived workflow state. Not a source of truth. | P1 |
| OpenSearch | Indexed raw/normalised security events. Raw SIEM logs never go in PostgreSQL. | P2 |
| RabbitMQ | Durable job distribution with retries and dead-lettering. | P2 |
| S3-compatible | Evidence, reports, exports, graph snapshots. Metadata stays in PostgreSQL. | P6/P9 |

## 6. Deployment profiles

| Profile | Mechanism | Status |
|---|---|---|
| Developer / Lab / Small | `docker compose` (single host) | P1 |
| Medium | Compose across nodes or Kubernetes | P9 |
| Enterprise / HA | Kubernetes + Helm, external HA PostgreSQL/OpenSearch | P9 |

**On-premises** runs every component inside the client network; core functions
need no cloud access. **Hybrid** enables chosen external endpoints (cloud LLM,
TI, IdP, object storage) behind an outbound-data policy (P3). Capacity figures
will be published only after they are measured; none are claimed here.

## 7. Cross-cutting concerns

| Concern | Phase 1 implementation |
|---|---|
| Configuration | Environment variables via `pydantic-settings`. Secrets must be supplied, with no insecure defaults. Startup fails if `VEXORA_SECRET_KEY` is missing or weak outside `development`/`test`. |
| Logging | JSON structured logs with `request_id`. Passwords, tokens and secrets are never logged. |
| Errors | One envelope: `{"error": {"code", "message", "details?", "request_id"}}`. No stack traces in responses. |
| API versioning | `/api/v1`. Breaking changes require `/api/v2`. |
| Health | `/health/live` (process) and `/health/ready` (PostgreSQL + Redis). |
| Security headers | API sets `X-Content-Type-Options`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Cache-Control: no-store` on API responses. Web sets a CSP. |
| Time | All timestamps are `timestamptz`, stored in UTC. |

## 8. Delivery roadmap

Phase gates from the master prompt §24 apply. A phase is done only when the
Definition of Done (§27) holds: migrated, authorised, validated, audited,
tested, documented. Phase 2 (SIEM integration framework) starts only after the
Phase 1 report (`docs/history/phase-1-report.md`) records a passing run.

The remaining master-prompt deliverables that belong to later phases, namely
the connector interface spec, canonical event schema, AI agent spec, skills
spec, attack graph and timeline models, and approval workflow spec, will be
written at the start of the phase that implements them. They are not written
earlier as speculative documents.
