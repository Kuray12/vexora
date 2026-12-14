# 07 — Development Environment

## Topology (docker compose)

```mermaid
flowchart LR
    B[Browser] -->|:3080| G[gateway<br/>nginx 1.27]
    G -->|/api, /health| A[api<br/>FastAPI :8000]
    G -->|everything else| W[web<br/>Next.js :3000]
    A --> P[(postgres<br/>pgvector/pg17)]
    A --> R[(redis 7.4)]
    K[worker<br/>orchestrator + scheduler] --> P
    M[migrate<br/>one-shot] --> P
```

| Service | Purpose | Published |
|---|---|---|
| `gateway` | Single origin for UI + API. **Overwrites** `X-Forwarded-For` with the real peer, so client IPs in audit logs and rate limits cannot be spoofed. | `0.0.0.0:${WEB_PORT:-3080}` |
| `web` | Next.js standalone server (non-root) | internal |
| `api` | FastAPI via uvicorn (non-root); trusts XFF only from the gateway's fixed IP (`VEXORA_GATEWAY_IP`, default `172.30.10.10`) | `127.0.0.1:8000` (debug) |
| `migrate` | `alembic upgrade head && vexora sync-registry && vexora import-sigma-library` (permissions, roles, agents; bundled SigmaHQ rules, only when the release changed), then exits; `api` and `worker` wait for it | — |
| `worker` | `vexora worker`: orchestrator step execution + scheduler; PostgreSQL-leased, safe to scale (`docker compose up -d --scale worker=2`) | — |
| `postgres` | Primary DB. Init script creates `<db>_test` for the test-suite | `127.0.0.1:5432` |
| `redis` | Password-protected; login rate-limit counters, no persistence | `127.0.0.1:6379` |

OpenSearch and RabbitMQ are **not** included yet. They are added in Phase 2,
when ingestion needs them.

## First start

```bash
python infrastructure/scripts/generate_env.py      # .env with random secrets (refuses to overwrite)
docker compose up -d --build
docker compose exec api vexora create-superadmin \
    --email you@your-org.tld --username you --full-name "Your Name" --organization "Your Org"
# → prompts for the password (min. 12 chars). Open http://localhost:3080
```

There are no default credentials. `--password-stdin` is available for
automation; a UTF-8 BOM and CRLF from Windows PowerShell pipes are stripped.

## Hot-reload development

```bash
docker compose up -d postgres redis
# API (uses apps/api/.env or exported VEXORA_* vars; see .env.example)
cd apps/api && uv sync && uv run alembic upgrade head && uv run vexora sync-rbac
uv run uvicorn vexora.main:create_app --factory --reload --port 8000
# Web (dev-only rewrite proxies /api → 127.0.0.1:8000)
cd apps/web && pnpm install && pnpm dev            # http://localhost:3080
```

Without the gateway the API sees `127.0.0.1` as every client's IP. That is
fine for development; never run this mode on a shared network.

## Tests

| Suite | Command | Needs |
|---|---|---|
| Backend unit + integration (80) | `cd apps/api && uv run pytest` | `postgres` running; uses the `<db>_test` database, rebuilt through Alembic down/up on every run |
| Backend lint/format | `uv run ruff check . && uv run ruff format --check .` | — |
| Frontend types + lint | `cd apps/web && pnpm typecheck && pnpm lint` | — |
| End-to-end (14) | `cd apps/web && pnpm exec playwright install chromium && pnpm test:e2e` | full compose stack + an E2E Super Admin (below) |

E2E setup (synthetic account on the reserved `.invalid` TLD):

```powershell
$pw = "E2e-" + -join ((48..57)+(65..90)+(97..122) | Get-Random -Count 24 | % {[char]$_})
$pw | docker compose exec -T api vexora create-superadmin --email e2e-admin@test.vexora.invalid `
      --username e2e_admin --full-name "E2E Test Admin" --password-stdin
# then write E2E_BASE_URL / E2E_ADMIN_EMAIL / E2E_ADMIN_PASSWORD into .env.e2e (gitignored)
```

E2E tests create `e2e-*@test.vexora.invalid` users in the target database. Run
them only against development or lab stacks.

## Operations

| Task | Command |
|---|---|
| Logs | `docker compose logs -f api` (JSON lines with `request_id`) |
| Re-sync permissions after upgrade | runs automatically in `migrate`; manual: `docker compose exec api vexora sync-rbac` |
| Backup | `docker compose exec -T postgres pg_dump -U vexora -Fc vexora > vexora.dump` |
| Restore | `docker compose exec -T postgres pg_restore -U vexora -d vexora --clean < vexora.dump` |
| Upgrade | `git pull && docker compose up -d --build` (migrate job applies migrations first) |
| Reset dev data | `docker compose down -v` (**destroys** the database volume) |

`VEXORA_SECRET_KEY` derives the encryption key for MFA secrets. Back it up
together with the database. Losing or changing it invalidates every enrolled
authenticator (users then need an MFA reset).
