<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="apps/web/public/brand/vexora-logo-dark.png">
    <img src="apps/web/public/brand/vexora-logo-light.png" alt="VEXORA" height="64">
  </picture>
</p>

# VEXORA AI-CARES CIT

**AI-powered SOC intelligence, investigation and response platform**, by Clarus-IT.

VEXORA works **on top of the security tools an organisation already has** (SIEM, EDR/XDR, firewalls, threat intelligence) and adds:

- an AI SOC analyst that triages and investigates alerts with evidence;
- correlation, an attack graph and timelines;
- threat intelligence and detection engineering;
- approval-based response.

It is **vendor-neutral** (not tied to one SIEM), **single-tenant**, and runs **on-premises or in the client's cloud**, including air-gapped environments.

> *Intelligence Without Boundaries.*

---

## Contents

[Features](#features) · [Architecture](#architecture) · [Requirements](#requirements) · [Installation](#installation) · [First steps](#first-steps) · [Updating](#updating-to-a-new-version) · [Backup & restore](#backup--restore) · [Development](#development) · [Repository layout](#repository-layout) · [Security](#security-model) · [Documentation](#documentation)

---

## Features

| Area | What it does |
|---|---|
| **SOC Operations** | Alert ingestion and normalisation from **Wazuh, Elastic Security, Splunk ES, IBM QRadar, Microsoft Sentinel**, optionally also EDR and firewall alerts (by API, or by **syslog** from FortiGate, PAN-OS, Huawei and any CEF/LEEF device), with a per-SIEM minimum level/severity filter. **Case Management**: every investigated alert lands in a case; the AI correlates the events and gives a verdict (true positive, false positive, benign, inconclusive) that an analyst confirms. Incidents (cases) with tasks, escalation, immutable evidence and approval history. Evidence-labelled **attack graph** and **event timeline** |
| **Threat Intelligence** | IOC sources: MISP, OpenCTI, ThreatFox, URLhaus, OTX, AbuseIPDB, VirusTotal, CISA KEV, FIRST EPSS, NVD. **Threat actors** and attribution. **Threat hunting** across every connected SIEM. **Vulnerabilities** with KEV/EPSS prioritisation |
| **Detection Engineering** | Bundled **SigmaHQ library** (3,299 rules) compiled for each SIEM. Custom Sigma rules with fixtures, backtests and four-eyes review. VEXORA correlation and anomaly analytics. ATT&CK coverage |
| **AI Intelligence** | AI SOC orchestrator with 12 specialised agents. AI gateway for **Claude, any OpenAI-compatible API or local Ollama**, with pseudonymisation and budgets. **AI Skills** and a marketplace (signed packages, 17 curated community SKILL.md skills). Platform-wide **AI Copilot** (Ctrl+J) that answers from your data with cited evidence |
| **Security Automation** | Vendor-neutral **playbooks** (including the OWASP Agentic Skills Top 10 incident-response playbooks, on by default) and **response actions**: contain hosts, block hashes and block IPs on **CrowdStrike, SentinelOne, Trellix ePO, Acronis, Wazuh AR, Palo Alto, FortiGate, Huawei**. Every action needs a second person's approval bound to the exact payload |
| **Platform** | Auth with MFA, lockout and SSO-ready sessions. Fine-grained RBAC with 10 roles. **Hash-chained audit log**. Data retention. Encrypted secrets with key rotation. S3-compatible evidence storage (client-side encrypted). PDF reports. **Signed update channel** with an updater agent and offline bundles. **Notifications** to Telegram (with commands), Email, Slack and Discord, per channel by event and severity |

**No fabricated data.** A feature whose data source is missing says so, instead of showing placeholder numbers.

## Architecture

```mermaid
flowchart LR
  subgraph Client["Client environment"]
    U[Analysts / browser] -->|HTTPS| GW[Gateway<br/>nginx]
    GW -->|/| WEB[Web<br/>Next.js]
    GW -->|/api| API[API<br/>FastAPI]
    API --- PG[(PostgreSQL)]
    API --- RD[(Redis)]
    WK[Worker<br/>orchestrator · sync · detection<br/>playbooks · retention · update checks] --- PG
    UPD[Updater agent<br/>optional] -. shared updates volume .- API
    WK -->|read-only| SIEM[SIEM<br/>Wazuh · Elastic · Splunk<br/>QRadar · Sentinel]
    WK --> TI[TI sources<br/>MISP · OpenCTI · …]
    API -->|approved actions only| EDR[EDR / XDR · Firewalls]
    API --> LLM[LLM provider<br/>Claude · OpenAI-compatible · Ollama]
    API --> S3[(S3-compatible storage<br/>optional)]
  end
  subgraph Clarus["Clarus-IT"]
    REG[Container registry]
    FEED[Signed update feed]
  end
  UPD -->|pull images| REG
  WK -->|check, outbound HTTPS| FEED
```

| Component | Role |
|---|---|
| **API** (`apps/api`) | FastAPI modular monolith: REST API, RBAC, audit, all business logic |
| **Worker** | The same image, run as `vexora worker`: connector sync, AI orchestration, detection rules, playbooks, retention, update checks. Several workers are safe (leases and advisory locks) |
| **Web** (`apps/web`) | Next.js UI |
| **Gateway** | nginx: one origin for UI and API; sets the client IP; upload limits |
| **PostgreSQL ≥ 15** | All state. Alembic migrations |
| **Redis** | Rate limiting and caches |
| **Updater** (`apps/updater`, optional) | Installs signed releases: backup, migrate, switch, health check, rollback |

The platform needs **no inbound access from Clarus-IT**. More detail: [docs/01-system-architecture.md](docs/01-system-architecture.md).

## Requirements

| | Minimum (lab / small SOC) | Recommended (production) |
|---|---|---|
| CPU / RAM | 4 vCPU / 8 GB | 8 vCPU / 16 GB |
| Disk | 50 GB | 200 GB+ SSD (alerts, audit, evidence; or S3 storage) |
| Software | Docker Engine 24+ with Compose v2 (Linux, or Docker Desktop for labs) | the same, or Kubernetes + Helm (`infrastructure/helm`) |
| Network | Outbound to your SIEM / EDR / TI and the LLM provider; outbound HTTPS to the update feed and registry (optional) | TLS in front of the gateway |

## Installation

Step by step, with checks and troubleshooting: **[Quick install](docs/00-quick-install.md)**.

### Docker Compose (standard)

```bash
git clone https://github.com/Kuray12/vexora.git && cd vexora

# 1. Secrets: creates .env with random passwords and the master key (never commit .env)
python3 infrastructure/scripts/generate_env.py

# 2. Start everything (migrations and bundled content are applied automatically)
docker compose up -d --build

# 3. First administrator (asks for the password: 12+ characters)
docker compose exec api vexora create-superadmin \
  --email admin@your.org --username admin --full-name "SOC Administrator"
```

Open **http://<server>:3080**, sign in and enrol MFA.

**Production checklist**
- [ ] Put TLS in front of the gateway (or terminate TLS in it). Set `VEXORA_ENVIRONMENT=production` and `VEXORA_COOKIE_SECURE=true` in `.env`.
- [ ] Keep `VEXORA_SECRET_KEY` in a password vault. It encrypts connector credentials, MFA seeds and evidence.
- [ ] Remove the `127.0.0.1` port mappings of postgres, redis and the API on shared hosts.
- [ ] Optional: enable the updater: `docker compose --profile updater up -d updater`.
- [ ] Optional: connect S3-compatible storage for evidence and reports (**Integrations → Storage Providers**).
- [ ] Set data-retention periods (**Administration → General Settings**).

### Kubernetes

A Helm chart for the stateless tiers is in [`infrastructure/helm/vexora`](infrastructure/helm/vexora); PostgreSQL and Redis are external. See [docs/09-hardening.md](docs/09-hardening.md#kubernetes--helm).

### Air-gapped installations

Clarus-IT supplies a signed **offline bundle** containing all images. Load the images (`docker load`), set the image lines in `.env`, then `docker compose up -d`. Later updates use the same bundles (see below). Without internet, the internet-based TI feeds (KEV, EPSS, NVD, AbuseIPDB, OTX, abuse.ch) and cloud LLMs are unavailable; local MISP/OpenCTI and Ollama work.

### Running from VS Code (development)

Open the folder in VS Code and run **Run and Debug → "VEXORA: API + Worker + Web"**. See [docs/08-vscode.md](docs/08-vscode.md).

## First steps

1. **Integrations → SIEM Connectors:** connect your SIEM. Every connector stays disabled until a real connection test passes.
2. **Integrations → LLM Providers:** add Claude, an OpenAI-compatible endpoint or a local Ollama.
3. **Integrations → Threat Intelligence Sources:** add MISP / OpenCTI / public feeds.
4. **Administration → Users / Roles:** create analyst accounts (L1, L2, incident responder, …).
5. **Detection Engineering:** enable library rules and analytics that match your data.
6. **Optional:**
   - EDR / XDR and Network Security connectors, and playbooks (**Security Automation**);
   - skills from the **Skill Marketplace**.

## Updating to a new version

Releases are **signed by Clarus-IT** and **pulled by the platform**; nobody needs access to your environment. Details: [docs/10-maintenance-and-updates.md](docs/10-maintenance-and-updates.md).

| Situation | How |
|---|---|
| **Online, with the updater** (recommended) | **Administration → System & Updates → Install**. The updater verifies the signature, backs up the database, migrates, switches and checks health, and rolls back automatically on failure. Automatic installs (e.g. security releases only, inside a maintenance window) can be enabled on the same page |
| **Air-gapped** | Upload the signed `vexora-X.Y.Z-offline.tar` on the same page; the same procedure runs |
| **Manual** (no updater) | `docker compose exec postgres pg_dump …` (backup), set the new image lines and `VEXORA_VERSION` in `.env`, then `docker compose run --rm migrate`, then `docker compose up -d` |

Check the running version in the page footer or under **System & Updates**. For bug reports, attach the **support bundle** from the same page: it contains no secrets, alert contents or evidence.

## Backup & restore

The database holds all state; evidence is in the database or your S3 bucket.

```bash
# backup
docker compose exec -T postgres sh -c 'pg_dump -U "$POSTGRES_USER" -Fc "$POSTGRES_DB"' > vexora-$(date +%F).dump
# restore (stop api/worker first)
docker compose stop api worker
docker compose exec -T postgres sh -c 'pg_restore --clean --if-exists -U "$POSTGRES_USER" -d "$POSTGRES_DB"' < vexora-YYYY-MM-DD.dump
docker compose up -d
```

Back up `.env` separately: without `VEXORA_SECRET_KEY`, encrypted credentials and evidence cannot be read. The updater also keeps the last 5 pre-update backups in the `updates` volume.

## Development

```bash
# backend
cd apps/api && uv sync && uv run pytest -q          # tests need the compose postgres (vexora_test DB)
uv run ruff check vexora tests migrations
# web
cd apps/web && pnpm install && pnpm dev               # http://localhost:3080, proxies /api to :8000
npx tsc --noEmit && npx eslint src e2e --max-warnings 0
CI=1 npx playwright test                              # E2E against a running stack
```

**Stack:**
- **Backend:** Python 3.13, FastAPI, SQLAlchemy 2 (async), Alembic, PostgreSQL, Redis, pySigma.
- **Frontend:** Next.js 16, TypeScript, Tailwind CSS 4, shadcn/ui.
- **Runtime:** Docker / Helm.

**Before you contribute:** see [CONTRIBUTING.md](CONTRIBUTING.md) for where code goes and the rules for bug fixes and migrations. CI runs lint, type checks, tests and image builds on every push: `.gitlab-ci.yml` on GitLab, `.github/workflows/ci.yml` on GitHub. Tagging `vX.Y.Z` triggers the signed release workflow (GitHub only for now, see [docs/11](docs/11-release-pipeline-setup.md)).

## Repository layout

```
apps/api/vexora/
  soc_operations/      alerts · investigations · incidents · correlation (attack graph, timeline)
  threat_intelligence/ threat_intel (IOCs, actors) · hunting · vulnerabilities · detection
  ai_intelligence/     llm (gateway) · orchestration · skills · copilot
  automation/          response (playbooks, actions, approvals)
  integrations/        connectors (SIEM, EDR, firewall, TI) · storage
  reporting/           dashboard · reports
  core/                identity · rbac · audit · settings · security · retention · system (updates)
apps/web/src/app/(app)/  (overview) · (soc-operations) · (threat-intelligence) · ai · automation · integrations · admin
apps/updater/          updater agent
release/               release tooling (build, sign, feed, offline bundle)
infrastructure/        docker (gateway, postgres) · helm · scripts
docs/                  architecture and guides · history/ (phase reports)
```

Full map: [docs/02-repository-structure.md](docs/02-repository-structure.md).

## Security model

- **Read-only integrations by default.** SIEM, TI and enrichment are read-only. Response actions need a request, a second person's approval bound to the SHA-256 of the exact payload, and an explicit execution.
- **Least privilege.** The backend enforces RBAC on every endpoint. The AI and its tools act with the user's permissions.
- **Secrets.**
  - Connector credentials are entered only in the UI and stored encrypted.
  - TLS is always verified: CA-validated, or the certificate is pinned on first use.
  - Evidence in object storage is encrypted client-side.
- **Tamper evidence.**
  - The audit log is append-only at the database level and hash-chained.
  - Incident evidence is immutable.
- **AI safety.** Data is pseudonymised before it leaves the platform (configurable), answers cite evidence, and the AI can recommend but never act.
- **Supply chain.** Releases are signed (Ed25519) and images are pinned by ID. Skill packages are signed by trusted publishers.

Report vulnerabilities privately to Clarus-IT; do not open public issues for them.

## Documentation

| Topic | Document |
|---|---|
| Quick install (Docker Compose, step by step) | [00](docs/00-quick-install.md) |
| Architecture · repository · database · RBAC | [01](docs/01-system-architecture.md) · [02](docs/02-repository-structure.md) · [03](docs/03-database-erd.md) · [04](docs/04-rbac-permission-matrix.md) |
| Design system · authentication | [05](docs/05-design-system.md) · [06](docs/06-authentication-authorization.md) |
| Development environment · VS Code | [07](docs/07-development-environment.md) · [08](docs/08-vscode.md) |
| Production hardening (audit chain, retention, key rotation, Helm) | [09](docs/09-hardening.md) |
| Maintenance, releases and updates · release pipeline and node setup | [10](docs/10-maintenance-and-updates.md) · [11](docs/11-release-pipeline-setup.md) |
| Detection content (Sigma library, analytics) | [detection-library](docs/detection-library.md) |
| Syslog from firewalls / network security devices | [syslog-ingestion](docs/syslog-ingestion.md) |
| AI Copilot · AI orchestrator · AI skills · PDF reports | [ai-copilot](docs/ai-copilot.md) · [ai-orchestrator](docs/ai-orchestrator.md) · [ai-skills](docs/ai-skills.md) · [reports](docs/reports.md) |
| Development history (phase reports: what was built, how it was verified, limitations) | [docs/history](docs/history/) |
| Changes per version | [CHANGELOG.md](CHANGELOG.md) |
| Third-party licences (SigmaHQ DRL 1.1, AiSOC MIT, community skills, libraries) | [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) |

## License

Proprietary © Clarus-IT. All rights reserved, except third-party components under their own licences ([THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)).
