# Changelog

All notable changes to VEXORA AI-CARES CIT. Versions follow [Semantic Versioning](https://semver.org):
MAJOR = breaking change, MINOR = new features (backward compatible), PATCH = bug and security fixes.
The release tool reads the section of the version being released as its release notes.

## [Unreleased]

### Added
- **Updates from the web for Git installations**: an installation cloned with `git clone` (Quick Install) can now be updated from **Administration → System & Updates**. The updater agent detects the checkout (git mode), fetches the branch every 30 minutes or on **Check for updates**, lists the new commits and installs them: fast-forward, build, database backup, migrations, switch and health check, with automatic rollback to the previous commit and images (and database restore if needed). Private repositories use a read-only deploy key. Verified end to end on a fresh install (update 1.0.2-rc.2 → 1.0.2-rc.3 in about 5 minutes; a failed build rolled back without interruption).
- **Brand Monitoring** (Threat Intelligence → Brand Monitoring): add a brand and its official domains; VEXORA generates the lookalikes attackers register (typos, look-alike ASCII and IDN characters, other TLDs including .co.id, brand plus lure words) and searches Certificate Transparency (crt.sh) for new certificates naming the brand. Every registered lookalike is checked continuously (risky ones every 10 minutes): DNS (A/MX/NS), web status (HTTP code, page title, redirects, parked, invalid TLS), creation and expiry date and registrar (registry RDAP via the IANA bootstrap, WHOIS fallback). Each domain gets a risk score with reasons and a change history (e.g. HTTP 404 → 200); the page refreshes every 15 seconds. Monitoring only: no takedown or triage workflow. New high-risk lookalikes can notify Slack, Discord, Telegram or e-mail (new event "Brand lookalike domain"). Lookalikes resolving to private addresses are never probed, redirects are checked hop by hop and TLS is always verified. New permission `brand_monitoring.manage` to add, edit, scan and re-check (SOC Manager, L2, Threat Hunter, Security Engineer); new dependency dnspython (ISC).
- **Incident-type playbooks with response procedures**: new built-in playbooks Phishing, Ransomware and Critical incident (all off by default); Malware, Possible account takeover and Data exfiltration (1.1.0) gain a phased response procedure. The procedures are written for VEXORA in the NIST SP 800-61 phases, cover the incident types of the SOCFortress Playbooks collection and link to it, NIST and CISA as further reading (no text reproduced). Playbook steps can now target user entities (identity actions such as revoking sessions); malware and ransomware playbooks propose a forensic triage collection.
- **Dashboard command center** (default view; the customisable widget grid stays available under "Widgets"): explainable security posture score with every deduction listed, live detection pipeline from data sources to response, incident lifecycle per stage, AI investigations with top ATT&CK techniques, recent incidents and alert volume trend. Every figure comes from real data.
- **VirusTotal** threat intelligence source: looks up public IPs, domains, file hashes and (opt-in) URLs seen in alerts during the last 7 days, within the key's per-sync and daily quota (public API: 4/min, 500/day; a 429 ends the sync quietly). Private IPs and internal names are never sent. Results (engine counts, community score, threat label, AS owner) appear in the alert context, the attack-graph entity panel and the AI `ti.lookup` tool, with a link to the VirusTotal report; values flagged by enough engines (default 3) become indicators for 7 days. Migration `e7b2c4d9a1f6` adds `vt_reports`.
- **Connection options for firewalls, with a blocklist feed for response without firewall credentials**: connecting FortiGate, PAN-OS or Huawei USG first asks how to connect, each option with a note on its trade-offs: *API / SSH* (instant blocking, needs an account on the firewall) or *Syslog + blocklist feed* / *Syslog only* (no API URL, token or SSH account needed). With the blocklist feed, approved Block IP actions (same request, approval, duration and lifting) are published at an authenticated per-connector URL that the firewall pulls (PAN-OS External Dynamic List, FortiGate External Block List, Check Point Network Feed, Cisco FMC Security Intelligence, …); blocks take effect at the next pull, not instantly. Feed password shown once, stored hashed, rotation audited; the connector page shows the last pull and the entries. The generic CEF / LEEF connector can use the feed too. See `docs/syslog-ingestion.md`.
- **Syslog ingestion for firewalls and network security devices** (`docker compose --profile syslog up -d syslog`; see `docs/syslog-ingestion.md`): a receiver on UDP/TCP 514 (optional TLS 6514) accepts messages only from the sender addresses of enabled connectors whose alert import is set to *Syslog*, keeps threat / IPS / antivirus events at or above the import severity and hands them to the normal import (triage, correlation, orchestration). FortiGate and PAN-OS can now import by syslog as well as by API (same event ids, no duplicates), Huawei USG / HiSecEngine imports IPS and antivirus logs, and a new *Other firewall / network security (syslog CEF / LEEF)* connector covers Check Point, Sophos, Cisco FTD, SonicWall, Juniper, WatchGuard, F5, Imperva and other devices that send CEF or LEEF. Helm: `syslog.enabled`.
- **Single sign-on with OpenID Connect** (Admin → Single Sign-On): Keycloak, Microsoft Entra ID, Okta, Google Workspace, Authentik or any OIDC provider with discovery. Authorization code flow with PKCE, state and nonce; ID tokens verified locally (RS/PS/ES, no `none`/HMAC). Group → role mapping with sync on sign-in (Super Admin can never be mapped), optional account creation, domain restriction, linking of local accounts only when explicitly allowed, VEXORA MFA unless the provider's MFA is trusted. Providers must pass a connection test before they can be enabled. SAML IdPs connect through Keycloak brokering. See `docs/06-authentication-authorization.md`.
- **MFA recovery codes**: 10 single-use codes when MFA is enabled (shown once, copy/download), usable at sign-in and to disable MFA; regenerate under Account. Use is audited with the number left.
- **Self-service password reset by e-mail** (off by default; Admin → General Settings): uses the first enabled e-mail notification channel and the public URL. Same answer whether or not the account exists, 30-minute single-use token in the URL fragment, all sessions revoked after a reset, SSO accounts excluded.
- **Frontend unit tests** with Vitest and Testing Library (`pnpm test`, also in CI): API client, formatting, navigation permissions, graph grouping, the login open-redirect guard and the recovery-code list.
- **Orchestrator agents run skills**: enabled VEXORA, signed or custom tool skills assigned to an agent (AI Skills → Run by agents → Change) run on an entity of the alert the agent processes (Indicator triage on IPs/domains/hashes, Account activity review on users, Host exposure review on hosts). Their results are added to the step output and to the evidence of the Triage and Investigation Analysts' AI analysis (pseudonymised). The orchestrator runs them as a system actor with read-only permissions only (threat intelligence, alerts, entity history, vulnerabilities): no SIEM searches, AI steps or code steps. At most 3 runs per step and 6 per orchestration run, within the step's timeout. Runs are linked to the alert and the orchestration run and audited; a failing skill never fails the step. See [docs/ai-skills.md](docs/ai-skills.md).
- **Skill registry**: an administrator can configure an https registry (a JSON index of signed skill packages; no default). The Skill Marketplace lists its packages, their publishers' trust and available updates. A package installs only after it is downloaded from the registry's host, its sha256 matches the index, and its Ed25519 signature verifies against a trusted publisher. Packages of untrusted publishers are listed but cannot be installed. Configuration and installs are audited.
- **Code steps in an isolated sandbox runner**: signed or custom skills can include `sandbox.python` steps (standard-library computation only, flagged "runs code in the sandbox" in the review). They run only in the optional `sandbox` service (`docker compose --profile sandbox up -d sandbox`): no network, read-only file system, no capabilities, non-root, CPU/memory/time limits, optional gVisor (`VEXORA_SANDBOX_RUNTIME=runsc`). The service exchanges job files with the API and worker over a shared volume; it never gets the Docker socket, secrets or the database. Without a running sandbox such steps fail with a clear reason. Helm: `sandbox.enabled` (needs a ReadWriteMany volume).
- **Fewer false positives from VEXORA analytics**: each analytic has exclusions on its grouping fields (source IPs and CIDR ranges, accounts and hosts with `*` wildcards), so scanners, VPN concentrators or service accounts are not alerted; findings on empty or placeholder values (`-`, `unknown`) are never alerted. Exclusions are audited and survive parameter resets and pack updates.
- **Noise tuning analytics** (Detection → VEXORA analytics): three analytics read VEXORA's own alerts, without querying the SIEM, and recommend tuning: *Alert flood* (one rule on one asset fires many times in an hour), *Repeatedly closed as false positive* (same rule and asset, at least 90% false positives over 7 days) and *Noisy rule with little value* (at least 95% of a rule's alerts end below the threshold or as false positive). Recommendations appear under **Tuning recommendations**; applying one creates a false-positive triage pattern for that rule (and asset) that expires after 30 days, and nothing is closed or suppressed until an analyst applies it (permission `alerts.close`). Critical alerts are never closed by a pattern, alerts already closed by a pattern are not counted again, and applied or dismissed recommendations are not reopened. They run every detection cycle and on demand (Scan now).
- **More Sigma log sources run on your SIEM**: generic `process_creation`, `file_event`, `dns_query` and `network_connection` rules (no product) run as Windows Sysmon rules; `webserver` and `proxy` rules map to the Wazuh access log decoder (`data.url`, `data.srcip`, `data.protocol`, `data.id`; headers as phrases in `full_log`) and to ECS on Elastic; AWS CloudTrail maps to the Wazuh AWS module (`data.aws.*`) and to Elastic's CloudTrail fields; Linux `process_creation`/`file_event` map to ECS on Elastic. A rule that uses a field without a mapping is still not run. Wazuh cannot run Sysmon-for-Linux style rules (auditd splits the command line) and now says so. Runnable agentic rules on Wazuh: 273 of 351; SigmaHQ on Wazuh: 2,807 of 3,299. The library is re-imported automatically (compiler version 5).
- **Agentic attack detections in the Sigma library**: the Sigma rules of [ThreatDefence Agentic Attack Detections](https://github.com/ThreatDefence/agentic-attack-detections) (MIT, release 2.15.1, commit b82d006) ship as a second built-in source next to SigmaHQ: 356 rules for AI agent attack frameworks (ARTEX, PentAGI, HexStrike, CAI, CLPZ and others), AI agent behaviours and general intrusion steps (AdaptixC2, VShell/SNOWLIGHT, FRP/NPS); 351 import (the 5 Sigma correlation rules are not supported yet). Maintainers refresh the pack with `python release/update_agentic_rules.py` (deterministic zip, manifest and licence updated, rules added / removed / changed listed); a weekly GitHub workflow opens a pull request when upstream changes, and a scheduled GitLab job can flag it. Detection → Library shows each source with its release and licence, filters by source and marks agentic rules; copied rules keep the source and licence, and matches carry the licence of their source. `vexora import-sigma-library` imports every source; a rule id already owned by one source is never taken over by another.
- **Case Management** (replaces "Investigations" in the menu): every investigated alert lands in a case, opened by AI triage or by an analyst and deduplicated per alert and per asset (24 h). Queue with KPIs and filters, and an "Import investigated alerts" action for existing alerts.
- **AI verdict**: the investigation analysis correlates the events (host, user, IP, process, time) and applies its skills' methodology to conclude true positive, false positive, benign or inconclusive, with a rationale that cites evidence. When the AI is confident the case is concluded "by AI" until an analyst confirms or changes it; inconclusive or low-confidence results stay in progress. Configurable under Auto Triage → Configuration (`ai_conclude`).
- **Notifications** (Integrations → Notifications, replaces "Telegram Bot"): Telegram, Email (SMTP with TLS), Slack and Discord channels; per channel the events (alert triaged by AI, case verdict, incident opened) and the minimum severity. Messages carry the verdict, reasoning, summary, findings, next steps and a link. Delivery queue with retries and history. New Telegram commands `/case` and `/incident`.
- **OWASP Agentic Skills Top 10 playbooks** (CC BY-SA 4.0): malicious agent skill, data breach via skill, skill supply chain. Enabled by default; they only gather evidence and propose actions that still need approval. Playbooks can now include a response procedure (phases, target times, checklists) and keyword triggers.
- SIEM connectors: minimum level/severity filter in the advanced settings (Wazuh default level 5; other SIEMs on their own scale).
- Dashboard time range (1/7/30 days or a custom range of up to 90 days), token-usage monitoring under LLM Providers.
- GitLab CI (`.gitlab-ci.yml`): lint, tests, type checks, web build, image builds, secret detection and SAST.

### Changed
- Sign-in page redesigned: the form is centred on a dark cybersecurity backdrop (network mesh with moving packets, receding grid, scan line; motion stops under reduced-motion).
- AI Settings: Agent Hub, Agent Workforce, AI Skills and Skill Marketplace are tabs of one page; Scheduled AI Tasks is a tab of Autonomous Operations. Old addresses redirect.
- Integrations: a connected vendor shows as connected in the catalog; editing a connector or notification channel is locked behind a confirmation and the retyped name (checked by the server).
- Sidebar modules fold (Overview and SOC Operations open after sign-in); login page and the investigation AI report redesigned.
- Documentation: phase reports moved to `docs/history/`; feature documents renamed (`ai-copilot.md`, `ai-orchestrator.md`, `reports.md`).

### Fixed
- **Quick Install reported a "-dev" version**: images built from source with `docker compose up --build` showed `<version>-dev` under System & Updates. Container images now report the VERSION file as is; only code run directly from a checkout (outside Docker) is marked `-dev`.
- Playbooks page: the list of ready connectors widened the card and pushed the "Recent runs" panel off screen. Cards now show only gaps (an action step no connector can carry out); long step descriptions wrap as one line of text.
- The connection note for cloud sources named Microsoft for every vendor; it now names the vendor (for example "the VirusTotal cloud API").
- `docker compose up` no longer tries to pull `vexora-api:dev` from Docker Hub for migrate, worker, sandbox and syslog (`pull_policy: never`); the api service builds or pulls that image.
- The Docker network subnet and the gateway address can be changed (`VEXORA_DOCKER_SUBNET`, `VEXORA_GATEWAY_IP`) when 172.30.10.0/24 overlaps another network on the host.
- AI investigations no longer fail with reasoning models (for example DeepSeek): VEXORA passes its effort level to OpenAI-compatible providers as `reasoning_effort` and retries once with low effort when the answer is cut off by the output limit (some providers cap output at about 8k tokens).
- Investigation reports stay concise during alert bursts: at most 15 timeline entries (repeated events folded into one), 8 findings, 4 hypotheses and 8 next steps.
- Pseudonymisation: masking is done in one pass on whole tokens, so a short value such as the user name "user" or "test" can no longer corrupt placeholders or words; placeholders the model rewrites ("HOST_1", "user_3") are mapped back to the real names; the model is told never to invent placeholders.
- Case management: new alerts for an asset reopen the case the AI concluded on its own instead of opening a duplicate case; analyst decisions stay final.
- Playbooks: a run whose enrichment returned dates (threat-intelligence first/last seen) is now saved instead of failing.

### Security
- Scheduled AI tasks: whoever edits a task becomes its owner, so a task can no longer be repointed to run with another user's permissions; only the owner can test its stored channels.
- Splunk query guard: single quotes no longer hide pipeline commands (`outputlookup`, `sendemail`, `collect`); same fix for generated Sigma searches.
- Task webhooks must be public `https://` destinations (checked when saved and before every send).
- Post-login redirects stay on VEXORA's own origin.
- CSV timeline export neutralises spreadsheet formulas.
- Model endpoints and connectors refuse link-local and cloud metadata addresses.
- Revoking a user's sessions (password change or reset, MFA reset, disable) also unlinks their Telegram chats.

## [1.0.2-rc.2] - 2026-11-24

Severity: feature

Release candidate 2: the updater now works on Docker installations that use the containerd image store.

- Updater: images are matched to the signed configuration digest through the registry manifest, so installs work on both Docker image stores (rc.1 was refused on the containerd store with "image does not match the signed release"). A moved or tampered tag is still refused.
- Updater: offline bundles are checked against the signature before `docker load`, by hashing each image configuration in the bundle.
- Updater: reads the host's registry login (read-only) to pull private release images.
- Release notes no longer repeat the summary and severity line.
- Includes everything from 1.0.2-rc.1 (customizable dashboard and new dashboard cards).

## [1.0.2-rc.1] - 2026-11-20

Severity: feature

Release candidate (beta channel): first release built, signed and published by the release pipeline.

- Customizable dashboard: reorder, resize, hide and restore cards; the layout is saved per user.
- New dashboard cards: alert volume by severity (14 days) with hourly trend, triage funnel, most alerted assets, incident response times and oldest open incidents.
- Severity colours in charts validated for colour-blind readers in light and dark mode.
- Updater: pre-flight checks (free disk, database ready, current version healthy) before anything is changed.
- Builds from source report `<VERSION>-dev` instead of `dev`; fixed an API start-up failure on such builds.

## [1.0.1] - 2026-11-20

Severity: bugfix

- Release tooling: `docker build` output is decoded as UTF-8 (the build failed to read output on Windows hosts).
- Semantic-version ordering of pre-releases (`1.0.0-rc.2` < `1.0.0`) no longer raises an error.
- First release installed through the updater agent (lab verification of backup, migration, switch and health check).

## [1.0.0] - 2026-11-20

First release delivered through the signed update channel.

- SOC operations: alerts from Wazuh, Elastic, Splunk, QRadar, Sentinel and (opt-in) EDR / firewalls; investigations, incidents with immutable evidence, attack graph, event timeline.
- Threat intelligence: IOC sources (MISP, OpenCTI, abuse.ch, OTX, AbuseIPDB, KEV, EPSS, NVD), threat actors, threat hunting, vulnerabilities, detection engineering (SigmaHQ library, custom rules, analytics).
- AI: orchestrator and agents, AI skills and marketplace, platform-wide AI Copilot with page context.
- Automation: playbooks and four-eyes response actions on EDR / firewalls.
- Integrations: SIEM, EDR/XDR, network security, threat intelligence, S3-compatible storage, LLM providers.
- Hardening: audit hash chain, data retention, secret-key rotation, Helm chart.
- Maintenance: versioned releases, signed update channel, updater agent with backup and rollback, offline bundles, support bundle.
