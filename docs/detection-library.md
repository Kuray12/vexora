# Detection Content: SigmaHQ Library, VEXORA Analytics, Fixtures

Date: 2026-11-19 · Code: `apps/api/vexora/threat_intelligence/detection/{library,runner,library_router}.py`

## What it is

- **Bundled rules:** 3,299 SigmaHQ community rules from release r2026-07-01, bundled in the image. The library works offline and is verified against its SHA-256 on import.
- **Agentic attack rules:** the Sigma rules of [ThreatDefence Agentic Attack Detections](https://github.com/ThreatDefence/agentic-attack-detections) (MIT) as a second source; the release and commit are in `builtin/agentic/manifest.json`. See *Updating the agentic rules* below.
- **Import:** `vexora import-sigma-library` runs in the `migrate` service. It is idempotent, keeps each rule's enable state, and re-imports only when the release or the compiler version changes. Rules removed upstream are disabled and marked.
- **License:** Detection Rule License 1.1. Authors are shown on every rule and every match (see THIRD_PARTY_NOTICES).

## Updating the agentic rules

The pack is pinned (works offline, verified by SHA-256) and reaches installations with VEXORA
updates. Refreshing it is a reviewed change, never an automatic download on customer systems:

1. `python release/update_agentic_rules.py` (latest `main`; `--ref v2.15.1` for a tag or
   commit; `--check` only reports). It keeps the manifest's `includes` paths, writes a
   deterministic zip with the licence, updates `manifest.json` and `LICENSE`, and lists the
   rules added, removed and changed. Set `GITHUB_TOKEN` to avoid API rate limits.
2. Run `tests/test_sigma_library.py`, review the listed rules, add a CHANGELOG line, commit.
3. Installations import it at their next upgrade: enable state is kept, rules removed upstream
   are disabled and marked, changed rules are recompiled.

Automation: `.github/workflows/detection-rules.yml` runs weekly (and on demand) and opens a pull
request `rules/agentic-<release>` with the change list; on GitLab, a pipeline schedule with
`VEXORA_RULES_CHECK=true` fails the `detection-rules` job when an update is available.

## Supported SIEMs

| SIEM | Query | How rules run | Data check | Runnable rules (r2026-07-01) |
|---|---|---|---|---|
| Wazuh | Lucene (`data.win.*`, `data.audit.*`, keyword phrases in `full_log`) | `_msearch`, 5 per request, `max_concurrent_searches=1` | `_count` per data kind (7 days); archives index used when present | 2,642 |
| Elastic | Lucene with the ECS Windows pipeline; keyword phrases in `message` | same as Wazuh, on the connector's **Detection rule indexes** (default `logs-*,winlogbeat-*,auditbeat-*,filebeat-*`) | `_count` (7 days) | 2,614 |
| Splunk | SPL search terms (pySigma Splunk Windows pipeline) | `search/jobs/export`, explicit epoch bounds, `| head 51`, `max_time=30`; on the connector's **Detection rule indexes** (default `*`) | `| tstats count by sourcetype` (7 days) | 2,555 (87 refused: need pipes/subsearches/macros) |
| IBM QRadar | AQL (VEXORA backend): keyword → `UTF8(payload) ILIKE`, Windows fields → Windows DSM properties | Ariel search bounded on `starttime` + `LAST n MINUTES`, polled up to 60 s, deleted afterwards | log source types, last 60 minutes | 1,421 |
| Microsoft Sentinel | KQL: ASIM parsers first (`imProcessCreate`, `imRegistry`, …), then Azure Monitor tables (`SecurityEvent`, `Event`) | Log Analytics query API, window enforced by `timespan`, `take 51` | each table / parser referenced by rules (7 days) | 1,397 |

Splunk, QRadar and Sentinel run one rule at a time, at most 60 rules per connector per 5-minute cycle (least recently run first; a rule's window then covers the time since its last run, up to 6 hours).

**Safety by design.** VEXORA never sends user-written SPL: a generated Splunk rule that contains a pipe, a subsearch or a macro is refused ("not supported"), because SPL commands can write or send data. AQL, KQL and Lucene are read-only query languages.

**Field mapping caveats.**
- Splunk: field names follow the Splunk Add-on for Microsoft Windows / Sysmon.
- QRadar: several properties used (e.g. `Process CommandLine`, `Parent Process Path`, `Service File Name`) are custom event properties of the Windows DSM that must exist and be enabled; Ariel searches need an API token with search permission.
- Sentinel: ASIM parsers must be available in the workspace (built in for current workspaces); keyword rules are not supported (no table).

## VEXORA analytics (correlation and anomaly)

Code: `apps/api/vexora/threat_intelligence/detection/analytics.py`. UI: **Detection Engineering → VEXORA analytics**.

Analytics are written once against **normalised event classes** and **logical fields**, then mapped to each SIEM. The SIEM computes the aggregation; VEXORA receives only grouped rows (count, distinct count, first/last time per group).

| Event class / field | Wazuh | Elastic (ECS) | Splunk (CIM) | Microsoft Sentinel (ASIM) | IBM QRadar |
|---|---|---|---|---|---|
| `auth_failure` | `rule.groups: authentication_failed / _failures` | `event.category:authentication AND event.outcome:failure` | `tag=authentication action=failure` | `imAuthentication`, `EventResult == "Failure"` | category 3000, name contains "fail" |
| `auth_success` | `rule.groups: authentication_success` | `event.outcome:success` | `action=success` | `EventResult == "Success"` | category 3000, name contains "succe" |
| `src_ip` / `user` / `host` | data.srcip / data.dstuser / agent.name | source.ip / user.name / host.name | src / user / dest | SrcIpAddr / TargetUsername / Dvc | sourceip / username / log source |

| Analytic | Kind | Default logic |
|---|---|---|
| Brute force from one source | threshold | ≥10 failures per source in 10 min |
| Repeated failed logins for one account | threshold | ≥15 failures per account in 10 min |
| Password spraying from one source | distinct count | ≥5 distinct accounts failing from one source in 15 min |
| Successful login after repeated failures | sequence | ≥5 failures, then a success from the same source, within 15 min |
| One account logging in from many sources | distinct count | ≥5 distinct sources per account in 60 min |
| Successful login from a new source for this account | anomaly (new value) | (account, source) pair not seen during a 7-day learning period |
| Spike in failed logins on a host | anomaly (volume) | hourly count ≥ max(20, mean + 3σ of a 7-day baseline) |

**How analytics run**
- **Enable / disable and tuning:** each analytic can be enabled or disabled, and its parameters tuned within safe ranges (*Defaults* restores them). All changes are audited.
- **Alerts:** an alert is titled "<analytic>: <source/account/host>". It carries the counts and the **recommended response steps**, which are shown in the alert rail.
- **Suppression:** the same group does not alert again within max(window, 30 min). Each new-value pair alerts once.
- **Anomaly baselines:** learned in VEXORA from the analytics' own runs (no long historical queries). Until the learning period ends the status is *learning* and no alert is raised.
- **Data needed:** "authentication events" are checked per SIEM. Analytics with no such data are not queried.
- **Coverage:** enabled analytics count towards ATT&CK coverage.

## Rule fixtures (custom rules)

- **What a fixture is:** a sample event in the rule's own (Sigma) field names, with an expectation: *must fire* or *must not fire*.
- **Evaluation:** VEXORA evaluates rules locally against fixtures (`detection/evaluate.py`) with Sigma semantics: case-insensitive wildcard matching, case-sensitive `|re`, keywords anywhere in the event, and `not filter` true when the field is absent.
- **Review gate:** **submitting or approving** a rule requires at least one *must fire* fixture and every fixture passing.
- **In the editor:** *Run against the editor* tests unsaved changes without storing anything. Fixture changes are kept in the rule history.

## Custom rule management

- **Edit, Copy, Delete:** available in *My rules* and in the editor (`detection.manage`).
  - Copy creates a new draft with a fresh Sigma id, the title "Copy of …" and the same fixtures.
  - Delete is refused while the rule is enabled. It is audited with the rule's status and content hash, and alerts already raised are kept.
- **Four-eyes approval:** the last author cannot approve or reject a rule.
- **Self-approval:** accounts with **`detection.approve_own`** (privileged; Super Admin by default) may approve their own rule.
  - It needs a written justification (at least 10 characters).
  - The note is stored as `[self-approval] …` in the history, audited as `detection_rule.self_approve`, and the rule is badged *self-approved*.
  - Rejecting your own rule is not possible: edit it instead.

## Response guidance

- Analytics ship recommended response steps that are shown with their alerts.
- This is the hook for Phase 8 playbooks: a playbook will be attachable per analytic or rule instead of static steps.

## Enable / disable

**What enabling does**
- An enabled rule runs every 5 minutes, from the worker, as a **read-only** query against each validated Wazuh or Elastic connector.
- A match on an event already ingested as an alert is linked to that alert, shown under **Detections** in the alert rail. Any other match becomes an alert titled "Sigma: …", which flows through triage, correlation and orchestration like any SIEM alert.
- Custom rules can be enabled too, but only once **approved** (four-eyes). Editing or deprecating a rule disables it.
- Bulk enable/disable works on the current filter. It requires the exact match count (preview first), and at most 1,500 library rules can be enabled at once. All changes are audited.

**Support check per rule** (shown in the "My SIEM" column)
- **Not supported:** no field mapping for that log source, e.g. cloud, proxy, macOS or Linux process creation.
- **No data yet:** the rule can run, but the SIEM had no matching events in the last 7 days. The check queries for Windows events, Sysmon events, Linux auditd and the Wazuh archives index.
- **Ready.**

| Data needed | Wazuh | Elastic | Rules |
|---|---|---|---|
| Windows + Sysmon | `data.win.eventdata.*` | ECS | 2,038 |
| Windows event logs | `data.win.*` | ECS | 508 |
| Keyword (any log) | phrases in `full_log` | phrases in `message` | 68 |
| Linux auditd | `data.audit.*` | not mapped | 28 |
| other (cloud, proxy, web, macOS, Linux process) | not mapped | not mapped | 657 |

## Load safeguards (added after the 2026-11-19 incident)

During validation, a single dry-run request against the customer's Wazuh indexer contained 20 leading-wildcard queries across all fields, over 7 days, executed in parallel by `_msearch`. The indexer stopped responding immediately afterwards. Since then:

1. **Sequential execution:** `_msearch` uses `max_concurrent_searches=1` with at most 5 searches per request.
2. **Keyword rules** are rewritten from `*a b*` into phrase queries, `"a b"`, on the raw log field only (`full_log` / `message`). They never search every field.
3. **Small windows:** a run covers the time since the previous run (5 minutes normally; at most 6 hours, and 1 hour on first enable). Each search has a 20-second server timeout. Backtests are limited to 7 days.
4. **Stop on failure:** a lost connection or a rejected request stops the cycle for that connector. The remaining batches are not sent.
5. **Auto-disable:** a rule that errors or times out on 3 consecutive runs is disabled automatically (audited, reason shown on the rule).
6. **Noise cap:** at most 50 matches are processed per rule per run, and the rule is flagged *noisy*.
7. **Single runner:** one worker runs detection at a time, via a Postgres advisory lock held on a dedicated connection.
8. **Error reporting:** connection-level errors (e.g. "server disconnected") are reported as connector errors, not "internal error".

## Known limitations

- **Coverage of the customer's data.** The SIEM holds Linux events only: no Windows events, no auditd, archives off. So only the 68 keyword rules have data today. Most SigmaHQ rules need Windows/Sysmon telemetry.
- **Wazuh alerts index only.** Without `wazuh-archives-*` (`logall_json`), rules only see events that Wazuh already alerted on.
- **Case sensitivity.** Wazuh `keyword` fields match case-sensitively, while Sigma intends case-insensitive matching, so some variants may be missed.
- **Log source conditions.** Conditions such as the Sysmon event ID are not added to queries.
- **QRadar negated filters.** These are written two-valued (`("f" IS NOT NULL AND …)`), so `not filter` keeps Sigma's meaning when a property is absent (fixed after reviewing AiSOC's compilation report).
- **Validation status.**
  - Wazuh (customer): after the indexer recovered (green), one keyword rule ran through the safeguarded path over 5 minutes: 54 ms, no error, cluster still green. A batch run of the 68 keyword rules has not been done yet.
  - Elastic, Splunk, QRadar, Sentinel: mock-tested only; **not validated** against real instances.
  - VEXORA analytics: mock-tested on all five SIEMs; not yet run against a real SIEM (none are enabled on the customer instance).
