# Phase 2 Report — SIEM Integration Framework (Wazuh first)

Date: 2026-11-18 · Target: Wazuh 4.14.6, Indexer `https://<wazuh-indexer-ip>:9200` (self-signed)

## Connection model (customer decision)

The Wazuh connector needs only **Indexer URL + username + password**.

TLS is never disabled. When no CA is supplied, VEXORA uses **trust on first
use** (like SSH `known_hosts`):

1. On save, VEXORA fetches the server certificate. No credentials are sent.
2. VEXORA stores the certificate's SHA-256 fingerprint and shows it for one-time verification.
3. Every later connection checks the fingerprint **immediately after the TLS handshake and before any HTTP bytes (credentials) are sent**. This is enforced by a custom network backend (`PinningBackend`), not after the response.
4. If the certificate is renewed, connections fail with a clear message. An administrator uses **Re-trust certificate**, which is audited with the old and new fingerprints.

A private CA (+ expected certificate name) remains available under *Advanced*.

## Delivered

| Component | Status |
|---|---|
| Connector framework (`connectors`, `connector_sync_jobs`, common `SIEMConnector` contract) | **IMPLEMENTED AND TESTED** |
| Wazuh Indexer adapter (read-only, OpenSearch `_search` + `search_after`, sort fallback `_id` → `id` → time) | **IMPLEMENTED AND TESTED** (mock); live: see validation status below |
| TLS: trust-on-first-use pinning (default) or private CA + expected name; pre-request pin enforcement; re-trust | **IMPLEMENTED AND TESTED** (incl. a real local TLS server: a wrong pin results in 0 bytes received); live: verified against the customer Indexer |
| Encrypted credentials (Fernet, purpose-bound key), never returned or logged | **IMPLEMENTED AND TESTED** |
| Canonical alert schema (`alerts`): source ID/ref/timestamp/level preserved, raw evidence ≤ 64 KB | **IMPLEMENTED AND TESTED** |
| Incremental sync: cursor, 5-minute overlap for late alerts, `UNIQUE(connector, source_event_id)` dedup, per-page commit, backoff (×2 per failure, max 1 h), health states | **IMPLEMENTED AND TESTED** |
| Event-driven lifecycle: new alerts ≥ threshold → orchestration run (`trigger_type=event`, idempotent per alert) | **IMPLEMENTED AND TESTED** |
| Telemetry dependency probe (healthy connector synced < 30 min) feeding agent readiness | **IMPLEMENTED AND TESTED** |
| Integration Center UI (add with certificate review, test, enable, sync now, rotate credentials, history, delete) | **IMPLEMENTED AND TESTED** (E2E without live SIEM) |
| Alerts UI (list, severity filter, search, detail with raw evidence and orchestration link) | **IMPLEMENTED AND TESTED** |
| Dashboard alert & connector metrics; SOC report **Alerts** section | **IMPLEMENTED AND TESTED** |
| Splunk ES, IBM QRadar, Microsoft Sentinel, Elastic Security adapters (see *Multi-SIEM connectors*) | **IMPLEMENTED AND TESTED** (mock only); **NOT VALIDATED** against real instances |
| OpenSearch event store / RabbitMQ | NOT ADDED: alerts (not raw logs) are stored in PostgreSQL; raw logs stay in Wazuh and are referenced by `source_ref`. Revisit when raw-event hunting arrives. |

## Live validation status against the customer Wazuh

| Check | Result |
|---|---|
| Network reachability `<wazuh-indexer-ip>:9200` from host and containers | ✅ after `network.host: 0.0.0.0` |
| Certificate retrieved through VEXORA API | ✅ SHA-256 `c7b4801d…6711ccd2`, SAN `127.0.0.1`, issuer Wazuh CA |
| Without a pin or CA, the self-signed certificate is rejected | ✅ `CERTIFICATE_VERIFY_FAILED` |
| Correct pin, no credentials | ✅ request reached Wazuh (HTTP 401) |
| Wrong pin | ✅ connection closed before any bytes were sent |
| Authentication, read permission (2026-11-19) | ✅ cluster `wazuh-cluster`, 375,147 documents visible in `wazuh-alerts-4.x-*` |
| First sync (2026-11-19) | ✅ 120 alerts ingested (24 h look-back), 0 unreliable timestamps, 0 truncated |
| Incremental sync | ✅ second sync re-read the 5-minute overlap: 17 fetched, 17 duplicates, 0 new runs |
| Least-privilege account | ⚠️ **OPEN**: the connector currently uses `admin` (`all_access`); replace it with the read-only `vexora` user |
| Version shown | Indexer reports `7.10.2`, which is OpenSearch's compatibility version number, not the Wazuh/OpenSearch release |

The connector UI shows **"Not yet validated"** until a real connection test
passes; only then can sync be enabled.

## Wazuh severity & signal mapping

| `rule.level` | VEXORA severity |
|---|---|
| 15 | critical |
| 12–14 | high |
| 7–11 | medium |
| 3–6 | low |
| 0–2 | informational |

The original level is kept (`source_level`, `source_severity = "level N"`).
Signals are derived deterministically from structured fields only:
`brute_force` (group `authentication_failures` or rules 5712/5720/5763/60204),
`successful_login_after_failures` (rule 40112), `encoded_powershell`
(`data.win.eventdata.commandLine`), `malware_detected` (VirusTotal positive,
rootcheck), `privileged_account` (target user administrator/admin/root).
Free text such as `full_log` never produces signals.

## Customer setup (Wazuh side)

Run on the Wazuh server. `read -s` keeps passwords out of shell history.

```bash
read -s -p "Wazuh indexer admin password: " ADMINPW; echo
read -s -p "New password for user vexora: " VXPW; echo
CA=/etc/wazuh-indexer/certs/root-ca.pem
API=https://127.0.0.1:9200/_plugins/_security/api

curl --cacert $CA -u "admin:$ADMINPW" -X PUT "$API/roles/vexora_read" -H 'Content-Type: application/json' \
  -d '{"cluster_permissions":["cluster_composite_ops_ro"],"index_permissions":[{"index_patterns":["wazuh-alerts-*"],"allowed_actions":["read"]}]}'
curl --cacert $CA -u "admin:$ADMINPW" -X PUT "$API/internalusers/vexora" -H 'Content-Type: application/json' \
  -d "{\"password\":\"$VXPW\"}"
curl --cacert $CA -u "admin:$ADMINPW" -X PUT "$API/rolesmapping/vexora_read" -H 'Content-Type: application/json' \
  -d '{"users":["vexora"]}'
unset ADMINPW VXPW
sudo ufw allow from <VEXORA_HOST_IP> to any port 9200 proto tcp   # restrict 9200 to VEXORA
```

## VEXORA side

**Integrations → SIEM Connectors → Add Wazuh connector**:

1. Enter URL `https://<wazuh-indexer-ip>:9200` and user `vexora` with its password, then **Save**.
2. On the connector page, compare the pinned fingerprint once with `openssl x509 -in /etc/wazuh-indexer/certs/wazuh-indexer.pem -noout -fingerprint -sha256`. Expected: `c7b4801d…6711ccd2`.
3. **Test connection**, then **Enable sync**.

## Multi-SIEM connectors

**Integrations → SIEM Connectors** lists every supported SIEM with a **Connect**
button. The form is generated from the backend vendor registry
(`vexora/integrations/connectors/vendors.py`, `GET /integrations/vendors`). It shows only
the required fields; index, sync interval, severity threshold and private CA
are under *Advanced*.

| SIEM | Required fields | API used (read-only) | Trust |
|---|---|---|---|
| Wazuh | Indexer URL, username, password | OpenSearch `_search` on `wazuh-alerts-*` | certificate pinned on first use, or private CA |
| Splunk Enterprise Security | Management URL (`:8089`), username, password | blocking search job over `index=notable` + paged `/results` | same |
| IBM QRadar | Console URL, SEC token | `GET /api/siem/offenses` (Range paging), `/api/siem/offense_types` | same |
| Microsoft Sentinel | Tenant ID, client ID, client secret, workspace ID | Entra ID client credentials → Log Analytics query on `SecurityAlert` (keyset paging) | system trust store (public Microsoft endpoints) |
| Elastic Security | Elasticsearch URL, username + password **or** API key | `_search` on `.alerts-security.alerts-default` | certificate pinned on first use, or private CA |

**Test before saving:** the Connect form has a *Test connection* button
(`POST /integrations/connector-tests`, permission `integrations.create`,
rate-limited and audited without secrets). It pins the certificate first, with
no credentials sent, then runs the vendor's checks. Nothing is stored. On
*Save*, the tested certificate pin is stored and, if the pre-save test
passed, the test is repeated automatically on the stored connector. So
"validated" always refers to the saved configuration.

Shared behaviour: secrets are encrypted per connector and never returned or
logged. Each connector stays disabled until a real connection test passes.
Changing the source (URL, index, workspace) clears the cursor and the test
result and disables sync. Raw evidence is capped at 64 KB.

Normalisation per vendor:

| SIEM | Severity | MITRE / category | Notes |
|---|---|---|---|
| Splunk ES | `urgency` | `annotations.mitre_attack.*`; category from tactic or `security_domain` | asset from `dest`/`dvc`, never `host` (the search head) |
| QRadar | magnitude 9–10 critical, 7–8 high, 4–6 medium, 2–3 low, 1 informational | category from offense categories | `offense_source` is typed only when its offense type is resolved from the appliance |
| Sentinel | `AlertSeverity` | `Tactics`, `Techniques` | entities parsed from the `Entities` JSON |
| Elastic | `kibana.alert.severity` (risk score kept as `source_level`) | `kibana.alert.rule.threat` | event time = `kibana.alert.original_time` |

Parts of these adapters are adapted from **AiSOC** (MIT); see
`THIRD_PARTY_NOTICES.md`. We did not copy their option to disable TLS
verification. Certificate pinning is used instead.

**Validation status:** the four new adapters are built from vendor API
documentation and tested against in-process mocks with synthetic data only.
The UI labels them "Not yet validated against a real instance". The first
real connection test for each one is the validation step. Field mappings may
need tuning against real data.

## Tests

- Backend: **130 passed** (20 Wazuh tests incl. real local TLS pinning; 14 multi-SIEM tests including test-before-save against a real local TLS server; per-vendor test/paging/normalisation plus API lifecycle for Splunk, QRadar, Sentinel and Elastic). All vendor behaviour is simulated by in-process mocks, and all fixtures are synthetic.
- E2E: **19 passed** (no live SIEM contacted; SIEM vendor list and form validation for Wazuh and Sentinel).

## Known limitations

- Alerts retention policy not yet defined; raw evidence capped at 64 KB per alert.
- Manager API (port 55000: agents, rule metadata) not yet used.
- Signal heuristics cover common Wazuh rules only; extend with real customer data after validation.
- `/integrations/tls-probe` lets holders of `integrations.create` (a privileged permission) open TLS connections to arbitrary HTTPS endpoints from the server. The endpoint is rate-limited and audited.
