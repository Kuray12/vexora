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
| **Overview** | **Command-center dashboard**: explainable security posture score (every deduction listed, "No data" when nothing is connected), live detection pipeline, incident lifecycle, AI investigations and alert trend; a customisable widget grid; PDF **reports** |
| **SOC Operations** | Alert ingestion and normalisation from **Wazuh, Elastic Security, Splunk ES, IBM QRadar, Microsoft Sentinel and Graylog**, plus EDR and firewall alerts (by API, or by **syslog** from FortiGate, PAN-OS, Huawei and any CEF/LEEF device), with a per-SIEM minimum level/severity filter. **Auto Triage** with AI pre-scoring and false-positive patterns. **Case Management**: every investigated alert lands in a case; the AI correlates the events and gives a verdict (true positive, false positive, benign, inconclusive) that an analyst confirms. **Incidents** with tasks, escalation, an ATT&CK attack-progression map, immutable evidence and approval history. **Service-level targets (SLA)** per incident priority and case severity, with at-risk / breached notifications. **Asset inventory** with business criticality that feeds alert, case and incident scoring (discovered from alerts and Velociraptor, CSV import). Evidence-labelled **attack graph** and **event timeline** |
| **Threat Intelligence** | IOC sources: MISP, OpenCTI, ThreatFox, URLhaus, OTX, AbuseIPDB, **VirusTotal**, CISA KEV, FIRST EPSS, NVD. **Cyber News**. **Brand Monitoring**: lookalike domains and Certificate Transparency, with DNS / web / RDAP checks and risk scores. **Threat actors** and attribution. **Threat hunting** across every connected SIEM. **Vulnerabilities** with KEV/EPSS prioritisation |
| **Detection Engineering** | Bundled **SigmaHQ library** (3,299 rules) and **ThreatDefence agentic attack detections** (351 rules for AI-agent attack frameworks), compiled for each SIEM, with per-SIEM data checks ("ready" / "no data yet" / "not supported"). Custom Sigma rules with fixtures, backtests and four-eyes review. VEXORA correlation, anomaly and noise-tuning analytics. ATT&CK coverage |
| **AI Intelligence** | AI SOC orchestrator with 10 specialised agents (triage, investigation, incident response, hunting, malware, detection, threat intel, forensics, vulnerability, reporting). AI gateway for **Claude, any OpenAI-compatible API or local Ollama**, with pseudonymisation and budgets. **AI Skills** and a marketplace (signed packages, skill registry, optional isolated sandbox for code steps). Platform-wide **AI Copilot** (Ctrl+J) that answers from your data with cited evidence |
| **Security Automation** | Vendor-neutral **playbooks** with NIST SP 800-61 response procedures (phishing, ransomware, malware, account takeover, data exfiltration, critical incident, OWASP Agentic Skills Top 10) and **response actions**: contain hosts, block hashes and IPs, revoke sessions and disable accounts on **CrowdStrike, SentinelOne, Trellix ePO, Acronis, Wazuh AR, Palo Alto, FortiGate, Huawei, Microsoft Entra ID, Okta**, plus forensic collection with **Velociraptor**. Firewalls without API credentials can block through an authenticated **blocklist feed** (EDL / External Block List). Every action needs a second person's approval bound to the exact payload and endpoint |
| **Integrations** | SIEM, EDR / XDR, network security, identity, forensics, TI sources, LLM providers. **Notifications** to Telegram (with commands), Email, Slack and Discord, per channel by event and severity. **Storage providers** (AWS S3, Wasabi, MinIO, Cloudflare R2, Backblaze B2, any S3-compatible) for evidence, reports and archives. Deleting a connector needs its name retyped |
| **Platform** | Local auth with MFA (TOTP + recovery codes), lockout and optional self-service password reset. **Single sign-on** with OpenID Connect (Entra ID, Okta, Google Workspace, Keycloak, Authentik, …) and group → role mapping. Fine-grained RBAC with 10 roles. **Hash-chained audit log**. Data retention, optionally **archived encrypted to the storage provider** before deletion. Encrypted secrets with key rotation. **Signed update channel** with an updater agent, offline bundles and web updates for Git installations |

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
- [ ] Put TLS in front of the gateway (or terminate TLS in it). Set `VEXORA_ENVIRONMENT=production` and `VEXORA_COOKIE_SECURE=true` in `.env` (an unset `VEXORA_ENVIRONMENT` already means production for the API; compose sets `development` for labs).
- [ ] Set `VEXORA_PUBLIC_URL` (e.g. `https://vexora.your.org`). It pins password-reset links and SSO callbacks; without it, privileged accounts get no self-service reset mail.
- [ ] Keep `VEXORA_SECRET_KEY` in a password vault. It encrypts connector credentials, MFA seeds and evidence.
- [ ] Remove the `127.0.0.1` port mappings of postgres, redis and the API on shared hosts.
- [ ] Optional: enable the updater: `docker compose --profile updater up -d updater`.
- [ ] Optional: connect S3-compatible storage for evidence and reports (**Integrations → Storage Providers**).
- [ ] Check the data-retention periods (new installations start with the recommended ones: audit log 365 days, closed alerts 180, Copilot and hunt results 90, cases 365, closed incidents 730 (archive only), response actions 730, operational logs 90; upgraded installations keep theirs, use **Use recommended periods**), and optionally archive to the storage provider before deletion (**Administration → General Settings**).
- [ ] If you use self-service password reset, pin the account e-mail channel (**General Settings → Self-service password reset**); reset mail stays off until one is pinned.
- [ ] Optional: change `VEXORA_DOCKER_IP_RANGE` / `VEXORA_GATEWAY_IP` if `172.30.10.0/24` overlaps a network you use.
- [ ] Host names of your SIEM / EDR must resolve from the VEXORA host (its DNS server). Otherwise use the IP address in the connector URL and the host name under **TLS server name**.

### Kubernetes

A Helm chart for the stateless tiers is in [`infrastructure/helm/vexora`](infrastructure/helm/vexora); PostgreSQL and Redis are external. With the ingress enabled, `config.trustedProxies` must be set (rendering fails otherwise). See [docs/09-hardening.md](docs/09-hardening.md#kubernetes--helm).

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
6. **SOC Operations → Assets:** check the discovered hosts and set criticality and owners (or import a CSV).
7. **Administration → General Settings:** switch on service-level targets (SLA), retention and, if wanted, self-service password reset.
8. **Optional:**
   - EDR / XDR, Network Security, Identity and Forensics connectors, and playbooks (**Security Automation**);
   - **Notifications** (Telegram, Email, Slack, Discord) and a **Storage provider**;
   - **Single Sign-On** (Administration) and **Brand Monitoring** (Threat Intelligence);
   - skills from the **Skill Marketplace**.

## Updating to a new version

Releases are **signed by Clarus-IT** and **pulled by the platform**; nobody needs access to your environment. Details: [docs/10-maintenance-and-updates.md](docs/10-maintenance-and-updates.md).

| Situation | How |
|---|---|
| **Online, with the updater** (recommended) | **Administration → System & Updates → Install**. The updater verifies the signature, backs up the database, migrates, switches and checks health, and rolls back automatically on failure. Automatic installs (e.g. security releases only, inside a maintenance window) can be enabled on the same page |
| **Air-gapped** | Upload the signed `vexora-X.Y.Z-offline.tar` on the same page; the same procedure runs |
| **Manual** (no updater) | `docker compose exec postgres pg_dump …` (backup), set the new image lines and `VEXORA_VERSION` in `.env`, then `docker compose run --rm migrate`, then `docker compose up -d` |

| **Git installation** (cloned with `git clone`) | **System & Updates** detects the checkout: it fetches the branch, lists new commits and installs them with the same backup, migration, health check and rollback. Optional commit-signature check with `VEXORA_GIT_ALLOWED_SIGNERS` |

**Before upgrading, read the release's entries in [CHANGELOG.md](CHANGELOG.md).** Entries marked ⚠ need action (for the current release, among others: set `VEXORA_PUBLIC_URL`, pin the password-reset e-mail channel, re-request response actions approved before the upgrade, set `trustedProxies` on Helm).

Check the running version in the page footer or under **System & Updates**; mention it in bug reports.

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
  soc_operations/      alerts · triage · investigations (cases) · incidents · assets · sla · correlation (attack graph, timeline)
  threat_intelligence/ threat_intel (IOCs, actors) · news · brand · hunting · vulnerabilities · detection
  ai_intelligence/     llm (gateway) · orchestration · skills · copilot
  automation/          response (playbooks, actions, approvals)
  integrations/        connectors (SIEM, EDR, firewall, TI) · syslog · notify · storage
  reporting/           dashboard · reports
  core/                identity (auth, MFA, SSO) · rbac · audit · settings · security · retention / archive · system (updates)
apps/web/src/app/(app)/  (overview) · (soc-operations) · (threat-intelligence) · ai · automation · integrations · admin
apps/updater/          updater agent
release/               release tooling (build, sign, feed, offline bundle)
infrastructure/        docker (gateway, postgres) · helm · scripts
docs/                  architecture and guides · history/ (phase reports)
```

Full map: [docs/02-repository-structure.md](docs/02-repository-structure.md).

## Security model

- **Read-only integrations by default.** SIEM, TI and enrichment are read-only. Response actions need a request, a second person's approval bound to the SHA-256 of the exact payload, and an explicit execution.
- **Least privilege.** The backend enforces RBAC on every endpoint. The AI and its tools act with the user's permissions. Approvals are bound to the payload and to the connector's endpoint and credentials.
- **Outbound connections are checked.** Connector, AI, webhook and probe traffic is resolved and vetted per request (cloud metadata and, where relevant, private addresses refused) and connects to the vetted address; changing an endpoint requires re-entering its credentials.
- **Secrets.**
  - Connector credentials are entered only in the UI and stored encrypted.
  - TLS is always verified: CA-validated, or the certificate is pinned on first use.
  - Evidence in object storage is encrypted client-side.
- **Tamper evidence.**
  - The audit log is append-only at the database level and hash-chained.
  - Incident evidence is immutable.
- **AI safety.** Data is pseudonymised before it leaves the platform (configurable), answers cite evidence, and the AI can recommend but never act.
- **Supply chain.** Releases are signed (Ed25519), the update feed carries a freshness check and images are pinned by ID. Skill packages are signed by trusted publishers.
- **Request limits.** The API refuses bodies over 2 MiB (`VEXORA_MAX_REQUEST_BODY_BYTES`; upload paths keep their own limits) and rate-limits sign-in, reset and feed endpoints.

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
