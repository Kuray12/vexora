# Reports (PDF)

Code: `apps/api/vexora/reporting/reports/` · Migration `0bb637904112` · UI: **Overview → Reports**

## Report types

| Type | Data permissions (generate & download) | Contents |
|---|---|---|
| SOC Operations Report | `ai.read` (plus each section's own permission) | Nine fixed sections: **Alerts, Cases, Incidents, Investigations, Attack Graph, Vulnerabilities, Execution History, Response Actions, Approvals**. See "SOC report sections" below. |
| Security & Access Report | `audit.read` + `users.read` | Sign-ins per day (success/failure), failure reasons, top failing identifiers & source IPs, lockouts, access denials, MFA failures, MFA coverage, privileged accounts (and those without MFA), administrative changes |
| Audit Trail Report | `audit.read` | Counts by category/outcome and chronological entries (optional category filter, max 2,000 rows, truncation stated) |

In addition, `reports.generate` is needed to generate and `reports.read` to
list and download. A user never sees, in the list or by ID, a report whose
data permissions they lack (`404`, not `403`).

## SOC report sections

Defined in `vexora/reporting/reports/soc_sections.py` as providers (title, intro, reader
permission, delivered-in phase, prerequisites, planned contents).

| Section | Reader permission | Status today |
|---|---|---|
| Alerts | alerts.read | Not available: Phase 2 ingestion + Phase 4 triage |
| Cases | incidents.read | Not available: Phase 6 |
| Incidents | incidents.read | Available (Phase 6a): opened, closed, open now, P1/P2 open, median response times, escalations, by severity and category, list |
| Investigations | investigation.read | Available (Phase 4): started, concluded, open, true positives, verdicts, investigation table, AI usage |
| Attack Graph | attack_graph.read | Available (Phase 5): entities, correlated pairs, users on several hosts, most connected entities, rule-based tactic sequences per host |
| Vulnerabilities | vulnerabilities.read | Available (Phase 6b): active findings, known exploited (KEV), rule-based priority, new/resolved in period, top CVEs, most exposed assets |
| **Execution History** | ai.read | **Included**: workflow KPIs, per-day/week chart, outcomes, triggers, priorities, event classes, workflow log (100 most recent), escalations, agent execution, blocking dependencies, scheduled operations |
| Response Actions | response.request / approve / execute | Not available: Phase 8 / V2-F |
| Approvals | response.approve | Not available: Phase 8 / V2-F |

An unavailable section renders as a dashed "No data source in this
installation" box that states what is missing and what the section will
contain. It never shows zeros or sample values. Executive-summary KPIs for
such modules show **N/A**. A section the author has no permission for is
omitted with a notice. When a module ships, set `implemented=True` and
register its builder in `BUILDERS`; no template change is needed.

## Period

Custom start and end dates (end inclusive) in an IANA timezone. The period
runs from 00:00 on the start date to 24:00 on the end date in that timezone,
converted to UTC for querying. At most 366 days, and not in the future.
Charts bucket per day up to 31 days and per ISO week beyond that. UI presets:
Today, Last 7/30 days, This month, Last month.

## PDF template

A4, Geist fonts embedded (SIL OFL, `assets/fonts/OFL-LICENSE.txt`), supplied
VEXORA logo.

1. **Cover**: dark brand band with grid, logo, CONFIDENTIAL tag, report type,
   title, period and timezone; a metadata grid (organisation, period, generated
   at/by, report ID); a handling notice; and a "Powered by Clarus-IT" footer.
2. **Executive summary**: KPI tiles, deterministic key observations, and a
   **data coverage** table stating which sources are included or not available
   (for example "SIEM alerts — No SIEM connector configured (Phase 2)").
3. **Numbered sections**: bar charts, per-day/week column charts, zebra
   tables with repeating headers, call-outs.
4. **About this report**: methodology.

Every content page has a header (logo, title, period) and a footer
(confidential + report ID, Powered by Clarus-IT, Page X of Y).

## Integrity & audit

The PDF is stored with its SHA-256. The digest is returned in
`X-Content-SHA256` on download, shown in the history, and recorded in the
`report.generate` audit entry. Downloads are audited (`report.download`).
Generation is rate-limited to 20 per user per 10 minutes and runs off the API
event loop.

## API

| Method & path | Permission |
|---|---|
| GET `/api/v1/reports/types` | reports.read |
| POST `/api/v1/reports` `{report_type, start_date, end_date, timezone, title?, categories?}` | reports.generate + type data permissions |
| GET `/api/v1/reports` (paginated, filtered to permitted types) | reports.read |
| GET `/api/v1/reports/{id}` · `/{id}/download` | reports.read + type data permissions |

## Limitations

- PDFs are stored in PostgreSQL (`bytea`) until the S3-compatible storage abstraction lands (Phase 9). There is no retention or deletion policy yet.
- Reports cover VEXORA's own data only. SIEM, incident and AI-analysis sections appear when those sources exist.
- Generation is synchronous (around 0.2–0.4 s for current volumes). Very large audit extracts are capped at 2,000 rows.
