# Phase 3 Report: AI Model Gateway and Agent Reasoning

Date: 2026-11-19

## Summary

VEXORA can now use a language model through one controlled path, the **model
gateway**. Two agents reason with it:

- **Triage Analyst** keeps its rule-based assessment and adds an AI assessment of the linked alert.
- **Investigation Analyst** investigates an alert using related alerts (shared host, user or IP within ±24 h).

Without an active, tested provider, nothing changes: triage stays rule-based and
investigation is reported as blocked.

## Delivered

| Component | Status |
|---|---|
| Providers: **Anthropic Claude** (official `anthropic` SDK 2.10), **OpenAI-compatible** (`/v1/chat/completions`), **Ollama** (`/api/chat`) | **IMPLEMENTED AND TESTED** (mock transports); **NOT VALIDATED** against a real model |
| LLM Providers page (`/integrations/llm`): add, test before save, test, activate (one active), settings, rotate key, delete, recent AI calls | **IMPLEMENTED AND TESTED** (E2E without a real model) |
| Gateway: active and tested provider only, hourly call budget, structured JSON output plus Pydantic validation (one corrective retry), call log | **IMPLEMENTED AND TESTED** |
| Outbound-data policy: pseudonymisation of hosts, users, IPs, domains, URLs and e-mails (also inside raw log excerpts), restored in the answer | **IMPLEMENTED AND TESTED** |
| Prompt-injection guard: evidence wrapped as untrusted data; attacker text in logs cannot change instructions; output is schema-bound and post-validated | **IMPLEMENTED AND TESTED** |
| Triage Analyst AI assessment (verdict, confidence, cited findings, false-positive considerations) | **IMPLEMENTED AND TESTED** |
| Investigation Analyst (timeline, hypotheses, findings, MITRE: observed vs AI-suggested) | **IMPLEMENTED AND TESTED** |
| Run detail UI: AI badge, provider/model, masked-value count, citations linked to alerts, timeline, hypotheses, output checks | **IMPLEMENTED** |
| Other agents needing a model (Incident Responder, Malware, Forensic, Reporting) | NOT IMPLEMENTED: still reported as blocked (`agent_implementation`) |

## How the gateway works

1. **Provider:** only the provider marked *active* is used, and only while its last connection test passed. Changing its URL, model or key clears the test.
2. **Budget:** at most `max_calls_per_hour` calls (default 200) per provider. Above that, triage falls back to rules and investigation retries later.
3. **Evidence:** the evidence pack is built from ingested alerts only.
   - The alert(s) of the run, with a raw excerpt of at most 4 KB.
   - Up to 40 related alerts that share an entity within ±24 h.
   - A 7-day history per entity: alert count, distinct rules, and how often the same rule fired.
   - Every item gets an id (`A1`, `A2`, ...).
4. **Masking** (on by default for cloud providers, off by default for Ollama): entity values become `<HOST_1>`, `<USER_2>`, `<IP_3>`, ... in the whole payload. Any remaining IPv4 or e-mail addresses are caught by pattern. The mapping exists only in memory for that call.
5. **Call:** the system prompt states that evidence is untrusted data and must be cited by id, and that the model recommends but never acts. The output is constrained by a strict JSON schema.
   - Claude: `output_config.format`, effort `low` for triage and `medium` for investigation.
   - OpenAI-compatible: `json_schema`, falling back to JSON mode.
   - Ollama: `format`.
6. **Validation:**
   - Pydantic validates the output, with one corrective retry.
   - Citations of unknown evidence ids are removed. A finding left without evidence is relabelled `ai_inferred`.
   - Malformed MITRE ids are dropped. Techniques are split into *observed* (reported by the SIEM) and *AI-suggested*.
   - All corrections are listed as "Output checks" in the run.
7. **Record:** every call is stored in `ai_invocations`: provider, model, task, status, attempts, latency, tokens, masked count, validated output and an error if any. The prompt itself is stored only as a SHA-256 hash.

Triage merges conservatively: either the rules or the model can escalate to
investigation, and neither alone can dismiss.

**Claude specifics:** default model `claude-opus-5-5`. Server-side refusal
fallback (`fallbacks: "default"`, beta `server-side-fallback-2026-07-01`) is
enabled for models that support it. A refusal or a truncated answer is
recorded as such and is never treated as a result.

## Security notes

- API keys are encrypted (purpose-bound key), never returned and never logged.
- A key can only be sent over `https://`; `http://` is allowed only for keyless local endpoints (e.g. Ollama), and the connection test warns about it.
- Managing providers requires `ai.manage` (privileged). The call history requires `ai.read`.
- Activating a provider asks for confirmation and states where evidence will be sent and whether it is masked.
- On-prem HTTPS endpoints with a private CA are not supported yet; they use the system trust store.

## Validation status

| Check | Status |
|---|---|
| OpenAI-compatible adapter against a real API (2026-11-19) | ✅ customer provider "Kenari", model `deepseek-v4-flash`: connection test passed, activated |
| AI triage on real Wazuh alerts (2026-11-19) | ✅ first 2 real triage calls succeeded on the first attempt, with 1–4 values masked. Verdicts: rule 5502 `likely_benign` (cites the 7-day history); rule 533 `insufficient_evidence` (does not guess) |
| Anthropic and Ollama adapters against real APIs | ⏳ **PENDING** (not configured on this instance) |
| AI investigation on real data | ⏳ **PENDING**: runs once a real alert triggers the investigation step |

## Alert workflow (added 2026-11-19)

Statuses: **New → Investigating / Triaged → Resolved / False Positive**.

- **Automatic:** a completed triage step moves *New* alerts of that run to *Triaged*, with the reason "automatic: triage completed (…)". Existing alerts were backfilled by the migration.
- **Permissions:** `alerts.update` (e.g. SOC L1) may set New, Investigating and Triaged. Closing (Resolved, False Positive) or reopening a closed alert requires `alerts.close` (SOC L2, SOC Manager).
- **False Positive** requires a reason. Every change records who, when and why, plus an audit entry in category `alerts`. Bulk changes are limited to 200 alerts per request.
- **Alerts page:**
  - totals (Total, Critical, High, Unresolved) and saved views (per browser);
  - severity and status filters, with multi-select for bulk status changes;
  - an AI-confidence badge when triage used AI;
  - an investigation rail with the triage/investigation assessment, entities, related alerts (±24 h, shared host/user/IP), recommended actions (not executed) and the status control.
- **New endpoints:** `PATCH /alerts/{id}/status`, `POST /alerts/status` (bulk), `GET /alerts/{id}/context`. `GET /alerts?status=…` (also `unresolved`); `GET /alerts/stats?hours=0` (all time).

## Tests

- Backend: **147 passed** (15 AI tests, 2 alert-workflow tests).
  - Claude via the real SDK against an `httpx2` mock (schema, effort, fallback, refusal, truncation, auth error).
  - Ollama and OpenAI-compatible.
  - Pseudonymisation round-trip.
  - Gateway retry, budget and call log.
  - Triage and investigation on real DB data, with citation and MITRE validation, plus prompt-injection placement.
  - Provider API: RBAC, no key leakage, activation rules.
- E2E: **22 passed** (3 new; no real model contacted; the alerts E2E never changes real alert statuses). E2E tests now read the live platform state, because a real Wazuh connector is configured.

## Known limitations

- Runs that were blocked before a provider existed are not re-executed automatically; submit a new request or wait for new alerts.
- Investigation searches ingested alerts, not raw SIEM events.
- No streaming; long investigations wait for the full answer (timeout configurable, default 120 s).
