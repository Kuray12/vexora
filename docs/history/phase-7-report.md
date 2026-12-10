# Phase 7 Report: AI Skills and Skill Marketplace

Date: 2026-11-19 · Code: `apps/api/vexora/ai_intelligence/skills/` · UI: **AI Intelligence → AI Skills / Skill Marketplace**

## Design decision: declarative skills, no arbitrary code

The architecture called for "signed skills executed in isolated containers". On the
docker-compose deployment that would need the worker to start containers, which in
practice means mounting the Docker socket. That is equivalent to root on the
customer's server, which is unacceptable for a product installed at client sites.

Phase 7 therefore ships **declarative skills**:

- A skill is a manifest: typed inputs, declared permissions, and up to 12 steps.
- Each step calls one tool from a fixed allowlist of **read-only VEXORA tools**.
- Step arguments are literals or `{{ inputs.x }}` / `{{ steps.id.field }}` lookups (no expressions).
- Conditions come from a closed set: an input's indicator kind, AI available, or an earlier step succeeded.

Code-execution skills stay **planned**. They need a dedicated, audited sandbox runner
(gVisor/Kata or a separate VM), not the application host.

## Tools (the complete allowlist)

| Tool | Permission | Does |
|---|---|---|
| `ti.lookup` | threat_intel.read | exact TI matches with attribution ("no match is not proof of safety") |
| `ti.ip_reputation` | threat_intel.read | latest reputation checks (e.g. AbuseIPDB) |
| `alerts.search` | alerts.read | alerts whose entities include a value (≤ 720 h, ≤ 50 rows) |
| `entity.profile` | attack_graph.read | entity history and top alerts |
| `vulns.asset` | vulnerabilities.read | prioritised active findings on a host |
| `siem.find_value` | threat_hunting.execute | exact-value search in every validated SIEM (Wazuh, Elastic, Splunk, Sentinel, QRadar); value allowlist `[A-Za-z0-9.:_-@/]`, ≤ 24 h (QRadar ≤ 6 h), ≤ 20 events, no leading wildcards |
| `ai.summarize` | ai.execute | one schema-validated, pseudonymised AI call through the gateway |

## Security model

- **Static review** (before install, on edit, on enable):
  - unknown tools or arguments;
  - references to unknown inputs or to later steps;
  - permissions a tool needs but the manifest does not declare;
  - unknown permissions;
  - **any privileged permission is refused**.

  The review shows the permissions, tools, whether the skill queries the SIEM, and whether data leaves VEXORA (only to the configured AI provider).
- **Permission intersection:** running a skill requires `skills.execute` plus every permission of its required steps. Optional steps whose permission the caller lacks are skipped and the reason is recorded. A run never has more than the tools need, nor more than the caller holds.
- **Limits:** 45 s per step, 150 s per run, step output stored up to 40 KB, 30 runs per user per 10 min.
- **Provenance:**
  - **VEXORA** skills ship in the image.
  - **Signed** packages must carry an Ed25519 signature over the canonical manifest, from a publisher an administrator trusted. Revoking a publisher disables its skills, and re-enabling re-verifies the signature.
  - **Custom** skills are authored in-house (`skills.create`). They start disabled until someone with `skills.manage` enables them, and editing disables them again. The `vexora.` key prefix is reserved.
- **Audit:** every install, update, enable/disable, uninstall, publisher trust/revoke and run is audited (category `skills`). Runs keep their inputs, every step's status and output, and the AI invocation ids.

## Bundled skills (product-neutral)

- **Indicator triage:** TI match, IP reputation (IP only), alerts in the last 7 days, optional AI summary.
- **Host exposure review:** prioritised vulnerabilities, alerts and history, optional AI summary.
- **Account activity review:** alerts and history for an account, optional AI assessment.
- **SIEM sweep for a value:** search every connected SIEM, plus a TI check.

## Importing public SKILL.md (Agent Skills format)

**What can be imported**
- A **SKILL.md** (YAML front matter `name` / `description` / `license` and markdown instructions), or a **.zip** containing one SKILL.md plus reference files.
- Upload is under **AI Skills → Import SKILL.md** and needs `skills.create`.

**How it becomes an instruction skill**
- **Evidence steps:** the read-only tools the importer ticks (TI match, IP reputation, related alerts, entity history, host vulnerabilities, SIEM search) run on the given *subject*. These steps are optional.
- **AI analysis step:** the model follows the SKILL.md instructions (plus reference `.md` files, at most 20,000 characters) over that evidence.
- **What the model can do:** the instructions wrap the imported text and state that the model can only write an analysis. It cannot run commands or call tools, and actions are returned as recommendations.

**Handling of the package contents**
- **Never executed:** scripts and other non-markdown files (`scripts/*.py`, binaries, assets) are listed as ignored.
- **Licence files:** `LICENSE*` files are shown to the reviewer and kept out of the AI instructions.
- **Front matter Claude Code uses** but VEXORA does not (e.g. `allowed-tools`) is listed as ignored.
- **Limits:** archives are read in memory (≤ 2 MB, ≤ 100 files, ≤ 200 KB of markdown). Nothing is written to disk.

**Review and enabling**
- The review flags the imported text as **untrusted** (prompt-injection risk) and shows the stated licence. Some public skills are proprietary or source-available.
- Imported skills (`source: skill_md`) start **disabled** until an Administrator enables them.

**Validated:** all 20 public SKILL.md files in `anthropics/skills` (main branch) were parsed, converted and passed the review. 17 say "Complete terms in LICENSE.txt"; 3 state no licence.

## Curated community skills and agents using skills

**Catalogue.** The Skill Marketplace lists **17 community SKILL.md skills**, filterable by role:

| Role | Skills |
|---|---|
| SOC L1 | incident classification, IOC enrichment, phishing e-mail headers |
| SOC L2 | incident triage, anomalous authentication, web-server log intrusion |
| SOC L3 / IR | incident triage, ransomware precursors, threat intelligence |
| Threat hunter | threat hunting (PEAK), hunt hypothesis, C2 beaconing, ransomware precursors, hunting from a TI report |
| Malware analyst | malware triage, extracting IOCs |
| Threat intelligence | TI enrichment and attribution, IOC enrichment |
| Reporting | security metrics and reporting, SOC operations |
| Detection engineering | SIEM detection |

**How they were selected (2026-11-19)**
- Sources: public repositories `mukul975/Anthropic-Cybersecurity-Skills` (Apache-2.0), `meltedinhex/analyst-ai-pack` (Apache-2.0), `jaskaranhundal/usap-skills` (MIT per skill) and `briiirussell/cybersecurity-skills` (MIT).
- Criteria:
  - defensive and analysis-only;
  - usable by any model provider (several declare `providers: [claude, openai, gemini, ollama]`);
  - no dependency on a specific agent runtime;
  - read in full and scanned for prompt injection, exfiltration instructions and embedded secrets;
  - redistribution-compatible licence.
- Rejected: skills that run host commands or build pipelines (log-watch, IOC-enrichment automation, auditd rule deployment), lab-hygiene-only skills, and skills tied to another product's multi-agent framework (incident-commander).
- Upstream scripts referenced by some skills are not bundled and never run. Only the methodology text is used. Two long skills are truncated at 20,000 characters (stated in their review).

**Install**
- Installing (Administrator, after accepting the review) enables the skill and assigns its default agents.
- Assignments can be changed per skill under **AI Skills → Guides agents → Change** (`skills.manage`, audited).

**Agents use enabled skills**
- When the **Triage Analyst** or **Investigation Analyst** (orchestrator steps, the investigation workspace's AI analysis and the Copilot) call the model, the methodology of the enabled instruction skills assigned to them is added to the instructions.
- At most 3 skills and 12,000 characters per call. Skills whose categories match the alert come first. Specialised skills (e.g. authentication, malware, network) are used only for matching alerts.
- The guidance cannot change the output schema, the evidence-citation rules or permissions, and the model is told to ignore anything else in it.
- The AI output lists **"Methodology from skills"**, the skills actually applied.
- The same works with every provider type (Anthropic, OpenAI-compatible, Ollama), because the skill is text in the prompt.
- Skills assigned to agents that are not AI-driven yet (Threat Hunter, Malware Analyst, Reporting, Detection Engineer, Incident Responder) can be run manually now. They apply automatically when those agents move to the model gateway.

## Publisher tooling (for partners and customers)

```
vexora skill-keygen > publisher.pem          # prints the public key to register
vexora skill-sign manifest.json --key publisher.pem --out package.json
```

`skill-sign` refuses manifests that fail the review. Packages are imported under
**Skill Marketplace → Import signed package**.

## UI

- **AI Skills:**
  - installed skills (enable/disable, run with a form built from the inputs, uninstall);
  - recent runs with the step timeline and outputs;
  - the custom-skill editor with live security review.
- **Skill Marketplace:**
  - catalogue with *Review & install*, where accepting the permissions is required;
  - signed-package import (verify, review, install);
  - trusted publishers;
  - the tool allowlist.
- **Alert rail → Skills:** runs a skill with an entity of the alert (e.g. Indicator triage on its IP). The run is linked to the alert.

## RBAC (unchanged matrix)

| Permission | Holders |
|---|---|
| `skills.read` | most roles |
| `skills.execute` | L2, Threat Hunter, Security Engineer |
| `skills.create` / `skills.update` | Security Engineer |
| `skills.manage` | Administrator (plus Super Admin) |

## Tests

- **Backend:** 217 passed (3 more for the community catalogue, agent assignment, guidance selection and an investigation call carrying a skill's methodology)
- Earlier: 214 passed, including 6 skill tests and 8 SKILL.md import tests (parsing, zip with scripts/references/licence, invalid inputs, import → enable → run with a mocked model). The 6 skill tests cover:
  - static review rejections;
  - signature round trip and tampering;
  - install, run and permissions;
  - optional AI step skipped or used;
  - custom-skill lifecycle;
  - signed install, revocation and re-enable refusal;
  - SIEM sweep safety (value allowlist, no leading wildcard).
- **E2E:** 32 passed (the marketplace/skills check is read-only).
- **CLI:** `skill-keygen` → `skill-sign` → verify, run in the API container.

## Not done / limitations

- Code-execution skills and isolated runtimes: planned.
- No remote marketplace registry yet: packages are imported as files.
- Skills are run manually or from an alert. Orchestrator agents do not call skills yet.
- `siem.find_value` on Sentinel uses KQL `search`, which scans many tables; it is bounded by time and row limits. It is mock-tested only on Splunk, QRadar and Sentinel.
