# V2 Phase A — Existing System Assessment & Gap Analysis

Date: 2026-11-18 · Scope: the "V2 Advanced Autonomous SOC Upgrade" prompt,
compared against the repository as it exists.

## 1. Key finding

The V2 prompt assumes that an Orchestrator, AI agents, a workflow framework,
SIEM connectors and an LLM gateway already exist. **They do not.** Only
**Phase 1 (Foundation)** of the original roadmap has been built:

| Present (Phase 1) | Absent |
|---|---|
| Auth (sessions, CSRF, MFA, lockout), RBAC (44 perms / 10 roles, escalation guards), users, roles, append-only audit, settings, honest dashboard, app shell, compose stack (gateway, web, api, migrate, postgres, redis), 55 backend + 10 E2E tests | Orchestrator, agents, workflow engine, workers, job queue, scheduler, SIEM connectors, canonical event schema, event store (OpenSearch), LLM gateway, analytics, UEBA, attack graph, timeline, governance/approvals, response |

The V2 upgrade is therefore mostly **new construction on top of the Phase 1
foundation**, not a modification of existing agent code. There is nothing to
duplicate.

## 2. Architecture assessment (what V2 can reuse)

| Existing asset | Reuse in V2 |
|---|---|
| Modular monolith (`vexora.core.*`, `vexora.modules.*`) | Orchestrator, agents, operations become `vexora.ai_intelligence.orchestration`, `vexora.agents`, `vexora.operations` packages in the same codebase |
| Same image for api/migrate | Worker process = same image, `vexora worker` command |
| RBAC registry + `require_permission` + escalation guards | New permissions added to the registry; guards unchanged |
| Append-only `audit_logs` + `record()` in the same transaction | Every orchestration decision and admin change is audited |
| PostgreSQL + Alembic | Durable workflow state, queue (row leasing via `FOR UPDATE SKIP LOCKED`), scheduler locks |
| Navigation registry with "planned" status | V2 pages switch from planned to available as they land |
| `StatTile` / `UnavailableState` (no fabricated metrics) | Operations dashboards keep the same honesty rule |

## 3. Gap analysis (status against the V2 prompt)

Status labels: **IMPLEMENTED AND TESTED** · IMPLEMENTED, NOT FULLY TESTED ·
PARTIALLY IMPLEMENTED · ARCHITECTURE ONLY · BLOCKED BY EXTERNAL DEPENDENCY · NOT IMPLEMENTED

| V2 § | Capability | Status before V2 | Blocking dependency |
|---|---|---|---|
| 3 | AI SOC Operations Manager (Orchestrator) | NOT IMPLEMENTED | — (engine can be built now) |
| 3.1 | Classification, selection, planning, execution, state, retries, health, audit | NOT IMPLEMENTED | — |
| 4.1 | Event-driven lifecycle | NOT IMPLEMENTED | SIEM ingestion (original Phase 2) |
| 4.2 | Scheduled operations | NOT IMPLEMENTED | — (scheduler can be built now) |
| 5 | 12 specialised agents | NOT IMPLEMENTED | LLM gateway (Phase 3) for reasoning; telemetry (Phase 2) for evidence |
| 6 | Pre-LLM analytics / ML pre-scoring | NOT IMPLEMENTED | Telemetry; no validated ML model exists |
| 7 | UEBA | NOT IMPLEMENTED | Historical telemetry for baselines |
| 8 | Attack graph | NOT IMPLEMENTED | Entity extraction from events |
| 9 | Event timeline | NOT IMPLEMENTED | Normalised events |
| 10 | 4-tier autonomy governance | ARCHITECTURE ONLY (permissions `response.*` exist) | Response integrations for Tier 2/3 |
| 11 | Adaptive detection | NOT IMPLEMENTED | Analyst verdicts on real alerts |
| 12–13 | Operations dashboard, agent observability | NOT IMPLEMENTED | — |
| 14 | Multi-SIEM | NOT IMPLEMENTED | Customer SIEM access (Wazuh first) — **question pending since Phase 1** |
| 15 | Evidence/trust framework | NOT IMPLEMENTED | LLM gateway + evidence store |
| 16 | V2 UI pages | NOT IMPLEMENTED | Depends per page |
| 19 | Security & reliability baseline | PARTIALLY IMPLEMENTED (Phase 1 controls) | — |

## 4. Dependency order (why the roadmap is reordered)

```mermaid
flowchart LR
    B[V2-B Orchestrator engine<br/>+ scheduler] --> C[V2-C Autonomous ops]
    S2[Phase 2 SIEM ingestion<br/>Wazuh] --> D[V2-D Analytics / UEBA]
    S2 --> E[V2-E Graph / Timeline]
    S3[Phase 3 LLM gateway] --> AG[Agent reasoning]
    B --> AG
    AG --> F[V2-F Governance + response]
    D --> AG
```

The orchestration engine (state machine, routing, persistence, scheduler,
observability) **does not depend on telemetry or a model**, so it is built
first, as the V2 prompt requests. Agents that need a model or telemetry are
registered and routable, but report **BLOCKED BY EXTERNAL DEPENDENCY** at
execution time. They never simulate output.

## 5. Technical decisions for V2-B

| Decision | Choice | Justification |
|---|---|---|
| Workflow engine | Durable state machine in PostgreSQL (`orchestration_runs` / `orchestration_steps`) | Plans are deterministic DAGs. PostgreSQL already provides transactions, row leasing (`SKIP LOCKED`) and recovery, with no new infrastructure. LangGraph (named in the original prompt) targets LLM reasoning loops. It may be adopted *inside* agents when the Phase 3 model gateway lands; it would compete with, not replace, durable run state. |
| Queue | PostgreSQL job leasing, not RabbitMQ (yet) | Run volume is bounded by alert volume after pre-filtering. RabbitMQ stays planned for high-throughput ingestion (Phase 2) if measurements require it. |
| Scheduler | Cron + IANA timezone (`croniter`), executions keyed `UNIQUE(schedule_id, scheduled_for)` | Duplicate prevention across multiple workers is enforced by the database, not by timing. |
| Agent decisions | Deterministic routing on **structured** fields only | Telemetry text is untrusted (prompt-injection safe by construction). Every routing decision records its reasons. |
| Agent registry | Code-defined (like RBAC), admin-tunable fields persisted | Versioned, reviewable definitions; enable/limits editable and audited. |

## 6. Risks

| Risk | Mitigation |
|---|---|
| Building agents without telemetry leads to "agent theatre" | Agents without dependencies report BLOCKED with the exact missing dependency; dashboards count real runs only |
| Worker crash mid-step | Leases expire; steps are reclaimed and retried within `max_attempts` |
| Duplicate runs for the same trigger | `idempotency_key` unique constraint |
| Penetration Tester misuse | Planner refuses to schedule it without an explicit authorised scope object; executes nothing intrusive in V2-B |
| Scope creep (17 pages, 12 agents, UEBA, ML) | Phased delivery with tests per phase; statuses reported honestly |

## 7. Roadmap

| Step | Content | Prerequisite |
|---|---|---|
| **V2-B (this delivery)** | Orchestrator engine, agent registry (12), worker, scheduler, APIs, Orchestrator / Agent Workforce / Executions / Autonomous Operations UI | none |
| Phase 2 | Wazuh connector, canonical event schema, OpenSearch, ingestion → `submit_trigger()` (event-driven lifecycle) | **Wazuh access (customer or local lab)** |
| Phase 3 | LLM model gateway, structured output validation, first real agent reasoning (Triage, Investigation) | Model provider (local Ollama/vLLM or cloud key) |
| V2-D/E | Pre-LLM analytics, UEBA foundations, attack graph, timeline | Phase 2 data |
| V2-F | Autonomy tiers, approvals, response, adaptive detection | Phase 2–3, response integrations |
| V2-G | Remaining UI, hardening, security testing | — |
