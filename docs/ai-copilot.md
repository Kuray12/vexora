# AI Copilot (platform-wide)

**AI → AI Copilot** (`ai.execute`) answers analysts' questions about their own environment. With it, every planned module of the navigation is delivered.

## How an answer is produced

1. **Plan:** one structured AI call. The model sees the question, the last six conversation turns and **only the tools this user may use**, and picks up to 4 tool calls.
2. **Tools:** VEXORA runs them with the user's own permissions, read-only, within 40 s each. Each result becomes evidence `E1…En`. A tool the user may not use is refused and shown as such.
3. **Answer:** a second structured AI call answers from that evidence and the conversation, and returns:
   - the evidence IDs it relied on (unknown IDs are removed and reported);
   - a confidence level;
   - limitations;
   - up to 3 follow-up questions.

Because only structured output is used (no vendor-specific tool calling), it works the same with every configured provider: Anthropic, OpenAI-compatible or local Ollama. Indicators in the question and in tool results are pseudonymised when the provider is set to. The usual hourly AI budget applies: two calls per question.

**Tools (20, read-only, each needs its module's permission)**

| Area | Tools | Permission |
|---|---|---|
| Alerts | `alert.get`: full analysis context of one alert (fields, entities, MITRE, AI triage, TI matches, IP reputation, detections, related alerts, linked investigations/incidents, response actions); `alerts.list` (filters: severity, status, hours, host); `alerts.overview`; `alerts.search` (by entity value) | `alerts.read` |
| Investigations | `investigations.list`, `investigation.get` (verdict, conclusion, latest AI analysis, activity) | `investigation.read` |
| Incidents | `incidents.open`, `incident.get` | `incidents.read` |
| Event timeline | `timeline`: ±24 h chronology around an alert ID, investigation ID, or entity value | `timeline.read` |
| Entities | `entity.profile` | `attack_graph.read` |
| IOC intelligence | `ti.lookup` (exact match), `ioc.search` (catalogue totals, or a text search on value/threat name), `ti.ip_reputation` | `threat_intel.read` |
| Threat actors | `threat_actor`: by name or alias, with ATT&CK techniques, targets and tools; or recently active actors | `threat_intel.read` |
| Threat hunting | `hunting.history` (recent runs and saved hunts); `siem.find_value` (bounded exact-value SIEM search) | `threat_hunting.execute` |
| Vulnerabilities | `vulns.overview` (by severity, KEV, top assets and CVEs), `vulns.asset` (one host, prioritised) | `vulnerabilities.read` |
| Integrations | `integrations.health`: every connector (SIEM, EDR, firewall, TI, storage) plus the AI provider (enabled, validated, last success, failures, last error, stale) | `integrations.read` |
| Response | `response.pending` | any response permission |
| Skills | `skill:<key>` for each enabled workflow skill | `skills.execute` + the skill's permissions |

Up to 5 tool calls per question. To analyse an alert, the planner is told to start with `alert.get`, then add `timeline`, `ti.lookup` or `threat_actor` only when useful.

**Skills**
- **Workflow skills** (bundled, signed, custom) that are enabled, and whose required permissions the user holds, are offered to the planner as tools named `skill:<key>`. A skill runs exactly as it does from AI Skills, with the user's permissions, and is recorded as a skill run and audited. Its own AI summary step is skipped, because the copilot writes the narrative, so a question still costs at most two AI calls.
- **Instruction skills** (imported SKILL.md and curated community skills) that are enabled and assigned to **AI Copilot** add their methodology to the answer call. The copilot picks the two that best match the question's words (name, description, tags, roles), within 8,000 characters. The answer shows **"Methodology from skills"**.
- **AI Copilot assignment:**
  - New installs are assigned to it by default.
  - Existing instruction skills were assigned to it by migration.
  - The assignment can be changed in AI Skills → Guides agents → Change.

**Boundaries**
- The copilot cannot change data or take actions. It recommends, and the analyst acts through the normal, approved flows.
- **Without an AI provider**, or when the budget is exhausted, it still looks up the IPs, domains, URLs, hashes and e-mails found in the question, and shows the raw results with an honest "AI answer unavailable" note.
- Conversations are **private** to their owner (others get 404) and can be deleted. Each question is audited (`copilot.ask`) with its length, the tools run and the AI invocation IDs, not the question text.

## UI

- A conversation list.
- A chat in which each answer shows:
  - the provider/model, confidence and number of masked values;
  - every tool run as an expandable `E#`, with cited ones highlighted;
  - limitations;
  - clickable follow-up questions.
- The tools available to the user are listed.

## Quick access from every page

- A floating **Ask Copilot** button (bottom right), also opened with **Ctrl/⌘+J**, shows a side panel on every page except AI Copilot itself.
- The panel is non-modal: the page stays visible and usable.
- It uses the same API, so each question is a normal conversation, listed in AI Copilot and opened there with **Open in AI Copilot** (`/ai/copilot?c=<id>`).
- The panel keeps its current conversation per browser tab.
- **Page context.** The question carries the page it was asked on. On an alert or incident detail page the planner is told which record is on screen, so "explain this alert" or "summarise this incident" resolves it, using the new `alert.get` (`alerts.read`) and `incident.get` (`incidents.read`) tools. The record is still read with the user's permissions.

## Tests

- **Backend:** `tests/test_copilot.py` (mock model):
  - indicator extraction;
  - plan → tools → answer, including tool permission refusal, de-duplication and invalid citation removal;
  - privacy and RBAC;
  - the lookup-only fallback without a provider;
  - page context resolving "this alert" via `alert.get`;
  - running an enabled workflow skill as a tool (its AI step is skipped; still two AI calls) and applying a matching community skill's methodology.

  Backend total: 251 passed (includes a smoke run of every read tool on the test database).
- **E2E:** read-only. The page and tool list are checked; no question is sent, because the instance uses a billed provider.

## Remaining (Phase 9b, hardening)

- Audit log hash chain (tamper evidence), and a retention/purge procedure.
- `VEXORA_SECRET_KEY` rotation, re-encrypting connector credentials, TOTP seeds and stored objects.
- Kubernetes / Helm and HA deployment.
