# Working on VEXORA

## Layout (where does my change go?)

| Change | Backend | Web |
|---|---|---|
| SOC operations (alerts, investigations, incidents, graph, timeline) | `apps/api/vexora/soc_operations/<module>/` | `apps/web/src/app/(app)/(soc-operations)/` |
| Threat intel, hunting, vulnerabilities, detection | `apps/api/vexora/threat_intelligence/<module>/` | `(threat-intelligence)/` |
| AI (gateway, orchestrator, skills, copilot) | `apps/api/vexora/ai_intelligence/<module>/` | `ai/` |
| Playbooks, response actions | `apps/api/vexora/automation/response/` | `automation/` |
| Connectors, storage | `apps/api/vexora/integrations/` | `integrations/` |
| Identity, RBAC, audit, settings, system/updates | `apps/api/vexora/core/<module>/` | `admin/` |
| Updater agent | `apps/updater/` | — |
| Release tooling | `release/` | — |

A backend module is typically `models.py` (tables), `service.py` (logic, plain async functions taking an `AsyncSession`), `router.py` (HTTP, permission checks) and tests in `apps/api/tests/test_<module>.py`.

New models are registered in `vexora/db/models.py`. New routers are registered in `vexora/main.py`. New permissions go in `vexora/core/rbac/registry.py` and `docs/04-rbac-permission-matrix.md`; a test compares the two.

## Before you push

```bash
cd apps/api && uv run ruff check vexora tests migrations ../updater ../../release && uv run pytest -q
cd apps/web && npx tsc --noEmit && npx eslint src e2e --max-warnings 0
```

In VS Code, the same checks are available as **Tasks → lint / test**.

## Rules

- **Bug fixes** come with a test that fails without the fix.
- **Migrations** are expand/contract and are never edited after they ship (see docs/10).
- **Changelog:** every user-visible change gets a line under `## [Unreleased]` in `CHANGELOG.md`.
- **No fabricated data:** a feature without a data source says so; it never shows placeholder numbers.
- **No secrets** in code, logs, tests, support bundles or commits. Credentials are entered in the UI only.
- **Tests:** E2E tests against a live installation stay read-only.

## Releasing

See [docs/10-maintenance-and-updates.md](docs/10-maintenance-and-updates.md).
