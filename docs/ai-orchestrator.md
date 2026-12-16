# V2 — AI SOC Operations Manager (Orchestrator)

Code: `apps/api/vexora/ai_intelligence/orchestration/` · Migration `c1e4ed86a309` · Worker: `vexora worker`

## 1. Components (V2 §3.1 mapping)

| V2 component | Implementation |
|---|---|
| Event Classification Engine | `classification.py`: deterministic class + rule-based ordinal priority (P1–P4) with per-point reasons; escalation rules |
| Agent Selection Engine + Task Planning Engine | `planner.py`: routing table per event class producing a step DAG (`depends_on`, `conditions`, `require_success`) with a rationale per step |
| Agent Execution Manager | `engine.execute_step`: handler under `asyncio.wait_for(timeout)`, outcomes succeeded / blocked / retry / failed |
| Workflow State Manager | `orchestration_runs`, `orchestration_steps` + `engine.advance` state machine |
| Evidence Aggregation / Investigation Context | `StepContext.prior_outputs` (structured outputs of earlier steps); full aggregation arrives with telemetry (Phase 2) |
| Policy Enforcement Interface | Agent tool allowlists + `max_autonomy_tier` (all agents Tier 0 in V2-B); RBAC on every API |
| Approval Coordination Interface | Escalation flag + pause/resume. Payload-bound approvals: **V2-F** |
| Retry and Failure Management | Bounded attempts (1–5), exponential backoff 5 s → 300 s cap, dependents skipped on failure |
| Agent Health Monitoring | 7-day per-agent stats from real step records; worker heartbeats |
| Audit and Execution Recorder | `orchestration_events` decision log (every classify/plan/queue/skip/start/finish) + `audit_logs` for human actions |

## 2. Run lifecycle

```mermaid
stateDiagram-v2
    [*] --> running: create_run (classify + plan)
    [*] --> rejected: plan refused (e.g. no authorised scope)
    running --> paused: pause
    paused --> running: resume
    running --> cancelled: cancel
    paused --> cancelled: cancel
    running --> completed: all steps terminal, none failed/blocked
    running --> blocked: ≥1 step blocked by missing dependency
    running --> failed: ≥1 step failed after retries
```

Step states: `pending → queued → running → succeeded | failed | blocked | skipped | cancelled`.
A pending step becomes eligible when all its dependencies are terminal. It is
then **skipped** if a required dependency did not succeed, if all its
dependencies were skipped, or if a condition is not met (the reason is
recorded). Otherwise it is **queued**.

## 3. Durability & concurrency

| Concern | Mechanism | Test |
|---|---|---|
| Restart safety | All state in PostgreSQL; queued steps wait for any worker | `test_expired_lease_is_reclaimed_after_worker_crash`; live check: worker stopped → run stays queued → completes after restart |
| Exactly-once claim | `SELECT … FOR UPDATE SKIP LOCKED` + lease owner/expiry | `test_concurrent_workers_never_claim_the_same_step` |
| Stale worker | Result written only if `lease_owner` still matches | same test (`lost_lease`) |
| Duplicate triggers | `orchestration_runs.idempotency_key` UNIQUE | `test_idempotent_run_creation` |
| Duplicate scheduled slots | `UNIQUE(schedule_id, scheduled_for)` + `ON CONFLICT DO NOTHING` | `test_scheduler_triggers_each_slot_exactly_once` (3 concurrent ticks) |
| Overlapping scheduled runs | Slot recorded as `skipped_overlap` while the previous run is active | same test |
| Cancellation during execution | Result discarded, step `cancelled` | `test_cancel_pause_resume` |

## 4. Routing table (V2-B)

| Event class | Agents (in order; conditions in brackets) |
|---|---|
| `authentication_attack` | Triage → Investigation [triage: needs_investigation] → Threat Hunter [success-after-failures OR P1] → Reporting [P1] |
| `suspicious_execution` | Triage → Malware [needs_investigation] → Forensic → Reporting [P1] |
| `malware` | Triage → (Malware ∥ Threat Intel) [needs_investigation] → Forensic → Reporting [P1] |
| `lateral_movement` | Investigation → Threat Hunter → Incident Responder (recommendation only) → Reporting [P1] |
| `network_threat` | Triage → Threat Intel [needs_investigation] → Investigation → Reporting [P1] |
| `vulnerability_intelligence` | Threat Intel → Vulnerability Analyst |
| `threat_intelligence` | Threat Intel → Threat Hunter [new_ioc] |
| `detection_quality` | Detection Engineer |
| `authorized_assessment` | none: always `rejected` (penetration testing and other offensive assessments are out of VEXORA's scope) |
| `scheduled:<op>` | one agent per operation (hunt, detection health, intel refresh, …) |
| `generic_alert` | Triage → Investigation [needs_investigation] |

Routing reads **only structured, enumerated fields**. The free-text title is
display-only, so instructions embedded in telemetry cannot change routing
(`test_untrusted_title_cannot_steer_routing`).

## 5. Agents

10 agents are defined in `agents.py` (identifier, version, responsibilities,
task types, skills, tool allowlist, required dependencies, autonomy tier,
timeout, attempts, output contract). Admins tune `enabled`, `timeout_seconds`
and `max_attempts` (audited).

| Agent | Can execute today? |
|---|---|
| Triage Analyst | **Yes**: rule-based pre-assessment, plus AI triage when a model provider is configured |
| Investigation Analyst | **Yes**, with a SIEM connector and a model provider |
| Threat Intel Analyst | **Yes**, with a threat-intelligence source |
| Vulnerability Analyst | **Yes**, with a vulnerability source (SIEM vulnerability detector or NVD / CISA KEV) |
| Incident Responder, Threat Hunter, Malware Analyst, Detection Engineer, Forensic Analyst, Reporting Analyst | **No**: BLOCKED (`agent_implementation`, and the malware sandbox for the Malware Analyst) |

Penetration testing and CI/CD review are not part of VEXORA: there is no agent for
them, and assessment requests are always rejected.

## 6. API (`/api/v1`, all audited where state changes)

| Method & path | Permission | Purpose |
|---|---|---|
| GET `/orchestrator/status` | ai.read | Workers, queue, run counts, dependency probes |
| POST `/orchestrator/preview` | ai.read | Dry-run classification + plan (nothing persisted) |
| POST `/orchestrator/runs` | ai.execute | Submit an analyst request (manual trigger) |
| GET `/orchestrator/runs` | ai.read | List (status, active, priority, trigger_type, escalated; paginated) |
| GET `/orchestrator/runs/{id}` | ai.read | Run + steps + decision log |
| POST `/orchestrator/runs/{id}/cancel\|pause\|resume` | orchestrator.manage | Run control |
| GET `/orchestrator/decisions` | ai.read | Recent decision events |
| GET `/agents` · PATCH `/agents/{key}` | ai.read · agents.manage | Workforce, stats, limits |
| GET/POST `/operations/schedules`, PATCH/DELETE `/{id}`, POST `/{id}/run`, GET `/{id}/executions` | ai.read / operations.manage | Scheduled autonomous operations |

The event-driven entry point for Phase 2 ingestion is
`engine.create_run(..., trigger_type="event", idempotency_key=<source event id>)`.

## 7. Scheduler

Cron expressions with an IANA timezone (`croniter`). Minimum interval:
5 minutes. No back-fill of missed slots. Manual "run now" uses the same slot
mechanism. No schedules are created automatically.
