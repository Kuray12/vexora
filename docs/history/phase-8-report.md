# Phase 8: Playbooks and response actions (SOAR)

## What it does

Analysts and playbooks can **contain hosts, block file hashes and block IP addresses** on the customer's own EDR, XDR and firewalls. Every action follows the same controlled path:

1. **Request**
   - The action names a capability, a connector, a target and a reason.
   - VEXORA resolves the target with read-only calls (e.g. host name → EDR device ID) and builds the **exact requests** it will send.
   - That request plan (without credentials) is shown and hashed (SHA-256).
2. **Approve**
   - Approval needs a second person holding `response.approve`.
   - The approval is bound to the hash the reviewer saw; if the plan changed meanwhile, the review is refused.
   - Self-approval is blocked unless the user holds `response.approve_own` (Super Admin only). That approval needs a written justification and is audited as `response.self_approve`.
3. **Execute**
   - Requires `response.execute`. The action is claimed atomically, so it cannot run twice.
   - Just before sending, VEXORA re-plans and refuses if anything changed since approval (host resolves to another device, connector settings changed).
4. **Undo**
   - A succeeded reversible action can be undone. The undo is requested as a new action and approved in the same way.
   - A block with a duration is lifted automatically when the duration ends. The approval covered the duration. Where the device supports expiry itself (PAN-OS tag timeout, Huawei blacklist timeout), the device lifts it.

Safeguards:
- Loopback, multicast and reserved addresses are always refused.
- Internal (private) addresses need an explicit "allow internal".
- Each firewall/XDR connector has **"Never block"** CIDR ranges, which are always refused.
- Only one open request is allowed per (action, connector, target).
- Every step is audited.

## Connectors (kind `edr` / `network`)

Integration is kept simple: pick the vendor, enter the API URL and credentials, run the connection test, enable. Credentials are encrypted, and on-prem HTTPS endpoints are certificate-pinned on first use. When enabled, the connection is re-tested every hour (health).

| Vendor | Page | Capabilities | Mechanism |
|---|---|---|---|
| CrowdStrike Falcon | EDR / XDR | contain / release host, block / unblock hash (SHA-256, MD5) | OAuth2 client; `devices-actions/v2`, custom IOCs (`prevent`) |
| SentinelOne | EDR / XDR | disconnect / reconnect agent, block / unblock SHA-1 | API token; `agents/actions/disconnect|connect`, `restrictions` (black_hash) |
| Trellix ePO | EDR / XDR | quarantine / release system | ePO Web API: apply / clear a quarantine tag + agent wake-up |
| Acronis Cyber Protect Cloud | EDR / XDR | isolate the workload of an Acronis EDR incident | MDR API `response_action?action=WORKLOAD_ISOLATE` |
| Wazuh active response | EDR / XDR | block IP on chosen agents | Manager API `PUT /active-response` with `!firewall-drop` |
| Palo Alto PAN-OS | Network Security | block / unblock IP, optional on-device expiry | User-ID API: register / unregister an IP tag of a dynamic address group (no commit) |
| Fortinet FortiGate | Network Security | block / unblock IP | REST API: address object `vexora-<ip>` in a block address group |
| Huawei USG / HiSecEngine | Network Security | block / unblock IP, optional on-device timeout | SSH CLI, host key pinned on first use; command templates editable |

**What the vendors cannot do through their API, and VEXORA does not pretend they can:**
- **Acronis:** reconnect is only in the console, and isolation is only by Acronis incident ID.
- **Wazuh:** `firewall-drop` cannot be removed through the API.

**Customer-side prerequisites:**
- **PAN-OS:** a dynamic address group plus a deny rule.
- **FortiGate:** an address group used in deny policies.
- **Trellix:** the quarantine tag and its policy.

These prerequisites are shown in each connector's setup notes.

**Validation status:** every adapter is implemented from the vendor's API documentation and covered by mock-API tests (request shape, auth header, error handling, idempotency).

- None has been run against a live instance yet; each card states this.
- **SentinelOne:** the blocklist body follows documented community integrations, not the official reference.
- **Huawei:** the default command is the USG blacklist command. Verify it against your firmware; it is configurable.

SIEMs (Elastic, Splunk, QRadar, Sentinel) are used by playbooks for evidence. Response runs on EDR/XDR and firewalls, plus Wazuh active response.

## Alert import from EDR and firewalls (opt-in)

Besides acting, EDR and firewall connectors can **import their alerts** into VEXORA. Turn it on with **Import alerts into VEXORA = on** in the connector settings; it is off by default, because these alerts often already arrive through the SIEM and would be duplicated. Imported alerts go through the same pipeline as SIEM alerts:
- normalised entities (host, IP, user, hash, process, URL), MITRE where the vendor provides it;
- correlation and AI orchestration from the configured severity;
- playbooks.

Events below **Import from severity** are not imported. The default is medium for EDR and high for firewalls, because threat logs are voluminous. Imports run every interval (default 5 min) and are idempotent (vendor event ID); each import also counts as a health check.

| Vendor | Source | Notes |
|---|---|---|
| CrowdStrike Falcon | Alerts API v2 (`alerts/queries/alerts/v2` + `entities/alerts/v2`) | scope Alerts (read); FQL time filter |
| SentinelOne | `GET /threats` (createdAt ≥, cursor) | confidence malicious → high, suspicious → medium |
| Trellix ePO | `core.executeQuery` on `EPOEvents`, ordered by AutoID | ePO's integer IPv4 encoding decoded |
| Acronis Cyber Protect | MDR API `GET /incidents` (cursor) | no time filter in the API; older incidents filtered locally |
| Palo Alto PAN-OS | threat log query job (`type=log&log-type=threat`) | severity filter in the query; firewall time zone setting for local log times |
| Fortinet FortiGate | `/api/v2/log/{disk|memory|fortianalyzer}/utm/ips` and `/utm/virus` | `_metadata.timestamp` filter |
| Huawei USG | not available | no documented log API; send its syslog to your SIEM |
| Wazuh | already imported by the Wazuh SIEM connector | |

**Validation status:** the request and response field names follow vendor documentation and well-known integrations. They are covered by mock tests, but none has been run against a live instance; this applies especially to the field names of CrowdStrike alerts, SentinelOne threats and ePO events.

## Playbooks

Seven built-in playbooks ship with the platform. They are vendor-neutral, disabled by default and enabled per playbook:

| Playbook | Trigger | Proposes |
|---|---|---|
| Block brute-force source | brute_force / password_spray, ≥ medium | block public source IPs 24 h |
| Possible account takeover | successful_login_after_failures, ≥ high | block source 7 d, contain host |
| Malware on an endpoint | malware category or malware_detected / hash_match, ≥ high | contain host, block file hash |
| Outbound command-and-control | outbound_c2, ≥ medium | block destination 7 d, contain host |
| Data exfiltration | data_exfiltration, ≥ high | block destination, contain host |
| Lateral movement / credential access | lateral_movement / remote_service_creation / credential_access, ≥ high | contain hosts (max 3) |
| Known-malicious indicator | an alert entity matches threat intelligence, ≥ low | block matched IPs 7 d, block matched hashes |

**How a run works**
- An enabled playbook runs once per new matching alert (worker, every 60 s), or manually from the alert panel.
- Evidence steps run automatically and read-only: TI lookup, IP reputation, host profile, open vulnerabilities.
- Action steps create **requests** on every enabled, validated connector that supports the capability:
  - `only_public` skips private IPs;
  - `only_malicious` requires a threat-intelligence match.
- A playbook never executes anything. Each proposed action waits for approval.
- The Playbooks page shows, per action step, which connectors are ready ("no connector" otherwise).

## UI

- **Security Automation**
  - Playbooks: enable/disable, steps, readiness, recent runs.
  - Response Actions: filter by status, request with exact payload preview, review/execute/undo dialog.
  - Approvals: what waits for me, whether approving or executing.
- **Integrations:** EDR / XDR and Network Security catalogues, with a capability badge on each vendor card. The connector page shows "Available for response actions" and its health checks.
- **Alert panel → Response:** matching playbooks (Run), actions for this alert, Request action (targets suggested from the alert's entities).

## Tests

- **Backend:** `tests/test_response.py`, 23 tests:
  - every adapter against a mock vendor API;
  - the four-eyes flow, including self-approval and a plan change after approval;
  - automatic expiry, RBAC and review binding over the API;
  - playbook matching, no duplicate auto-runs, and "no connector" reporting;
  - alert import for each vendor (filters, paging, normalisation), plus an opt-in end-to-end import into the alert pipeline that is idempotent.
- **E2E (read-only):** `e2e/response.spec.ts`.
