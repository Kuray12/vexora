# Phase 6d Report: Threat Actors and Detection Engineering

Date: 2026-11-19

Phase 6d completes Phase 6. **Cases** stays planned because it needs object
storage (Phase 9).

## Threat Actors (from OpenCTI)

**Source and storage**
- Read-only GraphQL queries, validated against the customer's OpenCTI 7.x. GraphQL introspection is disabled there, so each query was tested live with a 2-row limit.
- Imported per source and never merged across sources:
  - intrusion sets, threat-actor groups, campaigns and malware;
  - the ATT&CK techniques they *use* (with the ATT&CK catalogue for names and tactics);
  - the sectors, countries and regions they *target*;
  - the indicators that *indicate* them (attribution).
- OpenCTI's placeholder dates (`1970-01-01`, `5138-11-16`) are stored as **unknown**. MITRE citation markers are stripped from descriptions.

**Sync**
- The import runs in eight resumable stages with their own page budget per run (40 pages × 500 objects).
- The first full import continues every minute until done. While a backlog exists, finished stages are skipped, so the budget goes to stages that still have data waiting. After that, each stage is incremental on `updated_at`.
- Option on the OpenCTI form: *Import threat actors and ATT&CK context* (on by default).

**Where attribution appears**
- When an IOC hit matches an indicator the source attributes to an actor, the alert rail shows "Attributed by the source to …", linking to the actor.
- The actor page shows **Seen in your environment** with the matching entities.
- Wording is explicit: attribution is the source's assessment, and an exact IOC match is not proof the actor was involved.

**UI: Threat Intelligence → Threat Actors**
- Filters: kind, *seen in my alerts*, target, technique, and search by name or alias.
- Actor panel:
  - description and attributes;
  - techniques grouped by tactic, highlighted when tagged on your alerts in the last 90 days;
  - targets and references.

## Detection Engineering

**Rule library**
- Sigma rules, validated with the reference parser pySigma: YAML, structure, and condition resolution.
- Warnings for a missing id, description, level, false positives or ATT&CK tag.
- Live validation runs in the editor.

**Lifecycle**
- draft → review → approved → deprecated, with **four-eyes approval**: the person who made the last change cannot approve or reject. This is enforced in the backend.
- A rejection requires a note.
- Editing a rule in review or approved state sends it back to draft and clears the review.
- Every change and decision is kept as a version (history and earlier versions are viewable) and audited (category `detection`).

**Backtest** (read-only)
- The rule is converted to a Lucene query and run over a chosen past window (up to 30 days) on a validated Wazuh or Elastic connector.
- The result shows the exact query, the hit count, sample events and the mapping caveats.
- Field mapping:
  - **Wazuh:** Windows event channel (`data.win.eventdata.*`, `data.win.system.eventID`) and Linux auditd (`data.audit.*`);
  - **Elastic:** the bundled ECS Windows pipeline;
  - other log sources keep Sigma field names, and the UI says so.
- Log-source conditions (e.g. a Sysmon event type) are not added to the query.

**AI draft**
- *Draft detection rule* in the alert rail makes one model call through the AI gateway: pseudonymised, schema-validated and logged.
- The result is stored as an **unreviewed AI draft** with the model's rationale, limitations and false positives.
- It needs `detection.manage` + `ai.execute` and is only triggered by an explicit click.

**Export**
- Approved rules as one multi-document Sigma YAML file (audited). **VEXORA never deploys rules to the SIEM.**

**ATT&CK coverage (threat-informed)**
- Scope: techniques used by actors seen in your alerts, by actors targeting a chosen sector or country, or by all actors.
- Each technique is labelled with one of:
  - **Approved rule:** an approved library rule is tagged with the technique or its parent;
  - **Seen in alerts:** the SIEM alerted on it in the window;
  - **No rule, no alert.**
- The page states that a gap is a gap in what VEXORA can show, not proof of non-detection, because the SIEM's own rule set is not readable from the indexer.

**Permissions**
- New permission `detection.approve`, held by SOC Manager and Security Engineer.
- `detection.read` and `detection.manage` are now enforced.

## Fixes found during this phase

1. **TI sync skipped data after the page limit.** When a source had more than 50 pages (OpenCTI: more than 25,000 indicators), the cursor still advanced to "now", so older indicators were never imported.
   - The sync now stores a resume point, continues one minute later, and only advances the cursor when the backlog is done.
   - The customer's OpenCTI cursor was reset once on deploy to re-read the skipped indicators. Re-reads are upserts, so there are no duplicates.
2. **JSONB cursor updates could be silently dropped.** The cause was mutating a dict already held by the attribute. The intel stages now write a deep copy, and a test covers it.

## Tests

- Backend: **180 passed**. New tests cover:
  - actor and technique parsing, including the placeholder dates;
  - the staged import with budget, resume and incremental runs;
  - attribution in alert context;
  - the actor list, filters, detail and facets;
  - Sigma validation and conversion;
  - the four-eyes lifecycle, export and RBAC;
  - backtest query safety;
  - the AI draft, with a mocked model;
  - the TI backlog resume.
- E2E: read-only checks of the actor page, the editor's live validation (nothing saved), the coverage page, and that L1 has no detection pages.

## Validation status

| Feature | Status |
|---|---|
| OpenCTI queries (actors, techniques, targets, attribution) | Each query validated live against the customer's OpenCTI 7 |
| Full staged import | Running on the customer instance at the time of writing; see the connector's sync history |
| Sigma validation and Wazuh conversion | Tested with pySigma; no backtest has been run against the customer Wazuh yet |
| AI draft | Mock-tested only (no billed call made) |
