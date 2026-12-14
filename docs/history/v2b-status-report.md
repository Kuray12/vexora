# V2-B Status Report — Orchestrator & Autonomous Operations Foundation

Date: 2026-11-18

## Verification

| Check | Result |
|---|---|
| Backend tests (Phase 1 + V2-B; real PostgreSQL; migrations down→up) | **80 passed** (55 existing unchanged + 25 new), stable over 3 consecutive runs |
| Ruff lint/format, `tsc`, ESLint | clean |
| Migration on the existing dev database (with Phase 1 data) | applied cleanly; additive only (7 new tables) |
| Playwright E2E against compose stack with the real worker | **14 passed** (10 Phase 1 + 4 V2-B) |
| Live restart check | run submitted while worker stopped stayed `queued`, completed after worker start |

## Feature status (V2 §23 labels)

| Feature | Status |
|---|---|
| Phase A assessment & gap analysis | **IMPLEMENTED** (`docs/history/v2-phase-a-assessment.md`) |
| Event Classification Engine (deterministic, explainable) | **IMPLEMENTED AND TESTED** |
| Agent Selection + Task Planning (conditional, parallel, dependencies) | **IMPLEMENTED AND TESTED** |
| Persistent workflow state, resume after restart | **IMPLEMENTED AND TESTED** |
| Retries (bounded, backoff), timeouts, cancellation, pause/resume | **IMPLEMENTED AND TESTED** |
| Exactly-once step claiming across workers | **IMPLEMENTED AND TESTED** |
| Decision log / execution audit | **IMPLEMENTED AND TESTED** |
| Agent registry (12 agents), enable/disable, limits | **IMPLEMENTED AND TESTED** |
| Agent health & observability (stats, heartbeats) | IMPLEMENTED, NOT FULLY TESTED (no load/resource metrics) |
| Scheduled operations (cron+TZ, duplicate & overlap prevention, history) | **IMPLEMENTED AND TESTED** |
| UI: Orchestrator, Execution History + run detail, Agent Workforce, Autonomous Operations | **IMPLEMENTED AND TESTED** (E2E) |
| Triage Analyst execution | PARTIALLY IMPLEMENTED: rule-based only, no model or telemetry |
| Other 11 agents' reasoning | **BLOCKED BY EXTERNAL DEPENDENCY** (telemetry: Phase 2; model gateway: Phase 3; TI / vuln sources, sandbox, response integrations) |
| Event-driven lifecycle (ingestion → run) | ARCHITECTURE ONLY: entry point exists, **blocked by SIEM access** |
| Human approval checkpoints bound to payloads, 4-tier governance, kill switch | NOT IMPLEMENTED (V2-F) |
| Pre-LLM analytics / ML scoring, UEBA, attack graph, timeline, adaptive detection | NOT IMPLEMENTED (need Phase 2 data) |
| AI usage & cost tracking | NOT IMPLEMENTED (needs model gateway) |

## Security considerations

- Routing ignores free text; prompt injection via alert titles cannot change agent selection or priority.
- Analyst-submitted facts are labelled `not_verified`; no output claims verification it did not perform.
- Penetration Tester is never planned without a valid, unexpired authorised scope, and still cannot act (no approved execution policy).
- All agents are Tier 0 (read-only). No external modification path exists in V2-B.
- Leases prevent a crashed or slow worker from overwriting results.
- New permissions: `orchestrator.manage`, `agents.manage` (privileged), `operations.manage` (privileged). `ai.read` and `ai.execute` are now enforced.

## Known limitations

- `orchestration_events` has no retention policy yet; it grows with run volume.
- The worker heartbeat list shows recently stopped instances as online for up to 45 s.
- Agent statistics do not include CPU/memory; container resource limits are not set in compose.
- Analyst requests are typed facts, not ingested evidence; their value is testing routing and operations until Phase 2.
- Dependency probes always return "unavailable" until each integration ships its own health check.

## Remaining integration dependencies (blocking further V2 phases)

1. **Wazuh access** (customer instance or local lab) → Phase 2 ingestion, event-driven lifecycle.
2. **Model provider** (local Ollama/vLLM or cloud API key + outbound-data policy) → Phase 3 gateway, agent reasoning.
3. Threat-intel / vulnerability source credentials, malware sandbox, EDR/firewall test tenants → later agents and V2-F response.
