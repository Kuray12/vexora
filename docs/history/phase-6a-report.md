# Phase 6a Report: Incident Management

Date: 2026-11-19

Phase 6 is delivered in parts:

- **6a Incidents** (this report): no external dependency.
- **6b Threat Hunting and Vulnerabilities**: data from the connected SIEM.
- **6c Threat Intelligence**: needs the customer's choice of intelligence sources.
- **Cases with evidence files**: needs object storage.

## Delivered

| Component | Status |
|---|---|
| Incidents `INC-0001`: title, summary, severity, priority P1–P4 (default from severity), category, NIST-style lifecycle **New → Acknowledged → Containment → Eradication → Recovery → Closed** (forward only; reopen from Closed) | **IMPLEMENTED AND TESTED** |
| Detection time = **earliest linked alert**; stage timestamps (first time reached; skipped stages count as reached) → time to acknowledge / contain / recover / close | **IMPLEMENTED AND TESTED** |
| Links to investigations and alerts (alerts of linked investigations included); the link is also noted on the investigation | **IMPLEMENTED AND TESTED** |
| Escalation L1 → L2 → L3/IR → Management, with a mandatory reason | **IMPLEMENTED AND TESTED** |
| Response tasks per phase (containment / eradication / recovery / other); closing as *Resolved* is blocked while tasks are open | **IMPLEMENTED AND TESTED** |
| Closure with resolution (resolved / false positive / duplicate / accepted risk) and lessons learned | **IMPLEMENTED AND TESTED** |
| Append-only activity log; audit category `incidents` | **IMPLEMENTED AND TESTED** |
| Handover package (Markdown / JSON) built from recorded data only; export audited | **IMPLEMENTED AND TESTED** |
| UI: incident list (open / P1 / P2 tiles, filters, search) and detail (lifecycle stepper with timings, tasks, links, affected entities with graph links, activity, escalate, close and reopen dialogs); "Raise incident" from an investigation (pre-filled from its conclusion) | **IMPLEMENTED AND TESTED** (E2E with fixtures) |
| SOC report **Incidents** section (opened, closed, open now, P1/P2 open, median times, escalations, by severity and category, list) and the cover KPI "Incidents" | **IMPLEMENTED AND TESTED** |
| Cases with evidence attachments | NOT IMPLEMENTED: needs object storage (planned) |

## Permissions

| Action | Permission | Roles (system) |
|---|---|---|
| View, export handover | `incidents.read` | all SOC roles, auditor |
| Raise an incident, escalate | `incidents.create` | L1, L2, IR, SOC Manager |
| Lifecycle, tasks, notes, links | `incidents.update` | L2, IR, SOC Manager |
| Assign | `incidents.assign` (in addition) | L2, SOC Manager |

L1 can raise and escalate (ask for help) but cannot run or close an incident.

## Tests

- Backend: **155 passed** (1 new end-to-end lifecycle test; report test updated).
- E2E: incident lifecycle and L1 restrictions (fixtures only).

## Next

- **6b:**
  - Threat Hunting: read-only queries against the connected SIEM, starting with Wazuh.
  - Vulnerabilities: Wazuh 4.14 vulnerability states, enriched with CISA KEV and FIRST EPSS (public feeds).
- **6c:** Threat Intelligence sources (customer decision: e.g. MISP, OpenCTI, abuse.ch, OTX).
