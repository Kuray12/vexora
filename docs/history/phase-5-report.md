# Phase 5 Report: Correlation Engine, Attack Graph and Event Timeline

Date: 2026-11-19

## Summary

VEXORA keeps an **entity registry**: hosts, users, IPs, domains, URLs, processes
and file hashes, each linked to every alert it appears in. Two views are built
on it:

- **Attack Graph**: alerts and entities, connected only by links that come from evidence.
- **Event Timeline**: chronological reconstruction with original timestamps.

No link, sequence or timeline entry is produced by AI.

## Delivered

| Component | Status |
|---|---|
| Entity registry (`entities`, `alert_entities`): case-insensitive matching, first/last seen, alert count. Filled during every SIEM sync in the same transaction as the alert; existing alerts backfilled by the migration | **IMPLEMENTED AND TESTED**; live: 125 Wazuh alerts → 19 entities, 209 links |
| Attack graph API: seed = investigation, alert or entity; window ±6 h to ±7 days; depth 1 (shared entities) or 2 (all entities of related alerts); max 150 related alerts (flagged when truncated) | **IMPLEMENTED AND TESTED** |
| Link types: **observed** (alert → entity, structured field), **correlated** (entities in the same alert(s), weight = shared alerts), **temporal** (next alert on the same entity, with time gap). Every link carries its evidence alert ids | **IMPLEMENTED AND TESTED** |
| Tactic sequence: source MITRE tactics in order of first appearance, with a kill-chain-order flag; labelled rule-based, not proof | **IMPLEMENTED AND TESTED** |
| Event timeline: UTC time plus the original source timestamp and timezone, source reference, entities; analyst activity of an investigation interleaved | **IMPLEMENTED AND TESTED** |
| Entity search and profile: alerts, unresolved count, top rules, co-occurring entities | **IMPLEMENTED AND TESTED** |
| Export: timeline CSV/JSON and graph JSON (`timeline.export` / `attack_graph.export`), audited | **IMPLEMENTED AND TESTED** |
| UI: Attack Graph page (static force layout, pan/zoom, legend, node evidence panel, "center here"; alerts grouped by rule and temporal links hidden by default above 30 alerts) and Event Timeline page (grouped by day, severity filter, analyst activity) | **IMPLEMENTED AND TESTED** (E2E, read-only) |
| Entry points: alert rail (Graph / Timeline), investigation page (Graph / Timeline), entity search | **IMPLEMENTED** |
| SOC report **Attack Graph** section: entities, correlated pairs, users on 2+ hosts, hosts with 2+ tactics, most connected entities, tactic sequences per host | **IMPLEMENTED AND TESTED** |
| AI-suggested links in the graph | NOT IMPLEMENTED: AI output stays in investigations, labelled; deliberately not mixed into the evidence graph |

## Permissions

`attack_graph.read` / `timeline.read` to view (includes L1 and auditor). Export
needs `attack_graph.export` / `timeline.export` (L2, SOC Manager, Threat
Hunter). An investigation seed additionally needs `investigation.read`. A new
backend dependency, `require_any_permission`, covers endpoints shared by both
views (entity search and profile).

## Live observations (customer Wazuh)

- Only one host (`soc`) reports to this Wazuh, so it links to every alert. The UI groups alerts by rule for this reason (127 alerts → 13 rule groups).
- The tactic sequence for `soc` shows six tactics from Wazuh's MITRE tags (privilege escalation, defense evasion, persistence, initial access, impact, lateral movement). They are not in kill-chain order, which is consistent with routine activity (sudo, package installs, file integrity changes) rather than an attack. They are shown as a lead only.

## Tests

- Backend: **154 passed** (4 new correlation tests; report test updated).
- E2E: **25 passed** (1 new, read-only on live data).

## Known limitations

- The graph covers alerts only, not raw events. Raw-event search arrives with Threat Hunting (Phase 6).
- The layout is computed in the browser; graphs are capped at 150 related alerts per view.
- Entity normalisation is case-insensitive only (no FQDN/short-name or IP-range merging yet).
