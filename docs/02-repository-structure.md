# 02: Repository Structure

The code is organised **by product area, mirroring the navigation**. Each backend package and each frontend route group corresponds to one menu group. The whole repository opens as one folder in VS Code (see [08: Running in VS Code](08-vscode.md)).

```
vexora-ai-cares-cit/
├── .github/workflows/               ci.yml (lint, tests, builds) · release.yml (tag → signed release)
├── .vscode/                         run/debug configurations, tasks, settings, extensions
├── VERSION · CHANGELOG.md           single version source · release notes per version
├── apps/
│   ├── api/                         FastAPI backend (Python 3.13, uv)
│   │   ├── vexora/
│   │   │   ├── soc_operations/      SOC Operations
│   │   │   │   ├── alerts/            alert list, status, context rail
│   │   │   │   ├── investigations/    investigations, AI analysis, investigation copilot
│   │   │   │   ├── incidents/         incidents (cases): lifecycle, tasks, evidence, handover
│   │   │   │   └── correlation/       attack graph + event timeline (entity correlation)
│   │   │   ├── threat_intelligence/ Threat Intelligence
│   │   │   │   ├── threat_intel/      IOC intelligence, threat actors, TI sources (MISP, OpenCTI, …)
│   │   │   │   ├── hunting/           threat hunting (SIEM queries, saved hunts)
│   │   │   │   ├── vulnerabilities/   vulnerability findings and prioritisation
│   │   │   │   └── detection/         detection engineering (Sigma library, rules, analytics)
│   │   │   ├── ai_intelligence/     AI Intelligence
│   │   │   │   ├── llm/               model gateway: providers, pseudonymisation, budgets
│   │   │   │   ├── orchestration/     AI SOC orchestrator, agents, scheduler, worker
│   │   │   │   ├── skills/            AI skills, marketplace, community SKILL.md
│   │   │   │   └── copilot/           platform-wide AI Copilot
│   │   │   ├── automation/          Security Automation
│   │   │   │   └── response/          playbooks, response actions, approvals, EDR/firewall adapters
│   │   │   ├── integrations/        Integrations
│   │   │   │   ├── connectors/        connector framework + SIEM adapters (Wazuh, Elastic, Splunk, QRadar, Sentinel)
│   │   │   │   └── storage/           S3-compatible storage providers, encrypted objects
│   │   │   ├── reporting/           Overview
│   │   │   │   ├── dashboard/         dashboard
│   │   │   │   └── reports/           PDF reports
│   │   │   ├── core/                Administration & platform: identity, rbac, audit, settings,
│   │   │   │                          security, retention, system (version, signed updates, support bundle)
│   │   │   ├── api/                 HTTP cross-cutting: errors, middleware, pagination, logging
│   │   │   ├── db/                  engine, session, base model, model registry (db/models.py)
│   │   │   ├── config.py · cli.py · main.py
│   │   ├── migrations/              Alembic
│   │   ├── tests/                   pytest: unit + integration against real PostgreSQL
│   │   └── Dockerfile · pyproject.toml · uv.lock
│   ├── updater/                     updater agent (opt-in container): backup, migrate, switch, rollback
│   └── web/                         Next.js frontend (TypeScript, Tailwind, shadcn/ui)
│       ├── src/app/(app)/
│       │   ├── (overview)/            dashboard, reports
│       │   ├── (soc-operations)/      alerts, investigations, incidents, attack-graph, timeline
│       │   ├── (threat-intelligence)/ intel (iocs, actors), hunting, vulnerabilities, detection
│       │   ├── ai/                    orchestrator, agents, operations, executions, copilot, skills, marketplace
│       │   ├── automation/            playbooks, actions, approvals
│       │   ├── integrations/          siem, edr, network, threat-intel, storage, llm
│       │   └── admin/                 users, roles, audit, settings
│       ├── src/components/
│       │   ├── soc-operations/ · ai-intelligence/ · automation/ · integrations/ · admin/
│       │   └── ui/ · layout/ · common/ · auth/ · brand/   (shared)
│       ├── src/lib/                 API client, auth context, navigation registry, types
│       └── e2e/                     Playwright end-to-end tests
├── release/                         release.py: build, sign, feed, offline bundle (Clarus-IT only)
├── brand/ · docs/ · infrastructure/ (docker, helm, scripts)
├── docker-compose.yml · .env.example · README.md
```

Folders in parentheses, such as `(soc-operations)`, are Next.js **route groups**: they organise the code without appearing in URLs (`/alerts` stays `/alerts`).

## Where things are

| Menu group | Backend package | Web routes | Web components |
|---|---|---|---|
| Overview | `vexora.reporting` | `(overview)/` | `layout/` |
| SOC Operations | `vexora.soc_operations` | `(soc-operations)/` | `soc-operations/` |
| Threat Intelligence | `vexora.threat_intelligence` | `(threat-intelligence)/` | (in the route folders) |
| AI Intelligence | `vexora.ai_intelligence` | `ai/` | `ai-intelligence/` |
| Security Automation | `vexora.automation` | `automation/` | `automation/` |
| Integrations | `vexora.integrations` | `integrations/` | `integrations/` |
| Administration | `vexora.core` | `admin/` | `admin/` |

## Conventions

- **Python:**
  - type hints everywhere, and `ruff` for lint and format;
  - services are async functions taking an `AsyncSession` explicitly;
  - models live beside their module and are registered in `vexora/db/models.py` for Alembic.
- **TypeScript:** strict mode, the `@/` import alias, and no `any` in feature code.
- **Migrations:** one Alembic revision per schema change, and a shipped revision is never edited.
- **Tests** live next to the app they test. Synthetic fixtures are created inside the test and named as test data.
