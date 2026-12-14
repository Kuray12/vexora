# Phase 4 Report: Investigations Workspace and Investigation Copilot

Date: 2026-11-19

## Summary

Analysts can group alerts into an **investigation** and work on it in one place:

- record notes;
- run an **AI analysis** over the linked alerts;
- ask an **evidence-bound copilot** questions;
- record a **verdict** that can also close the linked alerts.

AI work runs in the worker, never inside a web request. AI output is advisory.
The verdict is always the analyst's decision.

## Delivered

| Component | Status |
|---|---|
| Investigations: `INV-0001` numbering, title, description, severity (default = highest linked alert), assignee, status *Open → In progress → Concluded → Closed* (reopen allowed), verdict (true positive / false positive / benign / inconclusive) | **IMPLEMENTED AND TESTED** |
| Linked alerts (max 200; duplicates ignored), entities aggregated from them, append-only activity log (created, alerts added/removed, notes, status, assignment, AI results, conclusion) | **IMPLEMENTED AND TESTED** |
| Alert integration: alerts linked to an investigation move *New/Triaged → Investigating* (if the user has `alerts.update`); concluding can set all linked alerts to *Resolved* or *False Positive* (requires `alerts.close`) | **IMPLEMENTED AND TESTED** |
| AI analysis (queued, executed by the worker, max 2 in parallel; leased with crash recovery). Same report and citation validation as the Investigation Analyst agent; up to 20 linked plus 40 related alerts | **IMPLEMENTED AND TESTED** (scripted provider) |
| Investigation Copilot: questions answered only from this investigation's evidence, notes, latest analysis and earlier answers. Citations verified; follow-up suggestions; the question itself is pseudonymised like the evidence | **IMPLEMENTED AND TESTED** (scripted provider) |
| UI: Investigations list (status filters, "assigned to me", search by title or INV number) and detail page (AI analysis, linked alerts, activity and notes, copilot, entities, conclude dialog) | **IMPLEMENTED AND TESTED** (E2E) |
| Alerts page: "Open investigation" or "Add to existing" from the rail and for selected alerts; the rail lists the investigations an alert belongs to | **IMPLEMENTED** |
| SOC report **Investigations** section: started, concluded, open now, true positives, verdict distribution, investigation table, AI usage | **IMPLEMENTED AND TESTED** |
| Platform-wide AI Copilot with tools | NOT IMPLEMENTED: needs a tool-permission design; remains planned |

## Permissions

| Action | Permission |
|---|---|
| View investigations | `investigation.read` (includes L1, auditor) |
| Create, edit, notes, link alerts, conclude, close or reopen | `investigation.execute` (L2, SOC Manager, Threat Hunter) |
| Run AI analysis or ask the copilot | `investigation.execute` **and** `ai.execute` |
| Apply a conclusion to linked alerts | `alerts.close` in addition |

All changes are audited in category `investigations`. AI requests are limited
to 3 queued or running per investigation, on top of the provider's hourly budget.

## API

- `GET/POST /investigations`; `GET /investigations/stats`; `GET/PATCH /investigations/{id}`
- `POST /investigations/{id}/alerts`; `DELETE /investigations/{id}/alerts/{alert_id}`
- `POST /investigations/{id}/notes`; `POST /investigations/{id}/conclude`
- `POST /investigations/{id}/analyses` (202); `POST /investigations/{id}/copilot` (202)

## Validation status

| Check | Status |
|---|---|
| Lifecycle, RBAC, alert side effects, queue, citation validation, masking | ✅ automated tests |
| AI analysis and copilot against the customer's real provider ("Kenari", `deepseek-v4-flash`) | ⏳ **PENDING**: not triggered by tests to avoid billed calls; run one from an investigation and review the result |

## Tests

- Backend: **150 passed** (3 new investigation tests; report test updated).
- E2E: **24 passed** (2 new). The E2E creates only test-fixture investigations without alerts and never calls the AI provider.

## Known limitations

- The copilot cannot search beyond the evidence pack (alerts plus related alerts ±24 h). Searching raw SIEM events comes with Threat Hunting (Phase 6).
- Investigation evidence is limited to the 20 earliest linked alerts per AI request.
- No attachments yet (object storage, Phase 6/9).
