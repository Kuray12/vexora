# Phase 6b/6c Report: Threat Intelligence, Vulnerabilities and Threat Hunting

Date: 2026-11-19

## Threat Intelligence Sources (6c)

The source list mirrors SIEM Connectors: pick a source, fill in the few fields
it needs, run **Test connection**, then enable it. It is the same connector
framework:

- encrypted secrets;
- certificate pinning for on-prem sources;
- a passing test is required before sync;
- worker sync with backoff and sync history.

| Source | Form | Imports | Status |
|---|---|---|---|
| MISP | URL, auth key | IDS-flagged attributes (IP, domain, URL, hashes, e-mail), tags, TLP | Mock-tested; **not validated** live |
| OpenCTI | URL, API token | STIX indicators with a single-observable pattern (complex patterns skipped) | Mock-tested; **not validated** live |
| abuse.ch ThreatFox | Auth-Key | Malware IOCs, ≤ 7 days per API call | Mock-tested; **not validated** live |
| abuse.ch URLhaus | Auth-Key | Recent malware URLs | Mock-tested; **not validated** live |
| AlienVault OTX | API key | Indicators of subscribed pulses | Mock-tested; **not validated** live |
| AbuseIPDB | API key | Blacklist (confidence ≥ 90% by default, at most once per 20 h); **opt-in** reputation checks of public IPs seen in alerts (max 50 per sync, re-checked after 24 h; private IPs never sent) | Mock-tested; **not validated** live |
| NVD (NIST) | API key (optional) | CVSS score/vector, CWE, description, status, references, for CVEs on your assets and in KEV only. Incremental updates plus a gradual backfill (40 CVEs per run without a key, 400 with one) | Mock-tested; **not validated** live |
| CISA KEV | none | Known Exploited Vulnerabilities catalogue | Mock-tested; **not validated** live |
| FIRST EPSS | none | Exploitation probability for CVEs known to VEXORA (only CVE ids are sent) | Mock-tested; **not validated** live |

### Indicator handling

- **Storage:** indicators are stored **per source**, never merged. Values are normalised (IP without port, lowercase domains, valid hashes only); expired indicators are not matched.
- **Matching:** an **exact match** between an indicator and an entity from the correlation registry (host and domain, IP, URL, hash, user and e-mail). Where matches appear:
  - the alert investigation rail;
  - the entity panel in the attack graph;
  - **IOC Intelligence → Sightings**;
  - the AI evidence pack.
- **Triage:** a match always marks the alert *needs investigation*, without any AI.
- **Threat Intelligence Analyst agent:** now runs as a deterministic IOC lookup (no AI).
- **What a match means:** not proof of compromise, and no match does not mean clean. The UI says so.

## Vulnerabilities (6b)

- **Data source:** the Wazuh 4.8+ vulnerability detector state (`wazuh-states-vulnerabilities-*`), read through the existing Wazuh connector every 6 h after a successful alert sync.
- **Snapshots:** each snapshot upserts findings (asset, CVE, package, version). A finding missing from a **complete** read becomes *resolved*; an incomplete read never resolves anything.
- **Enrichment:** CISA KEV and FIRST EPSS, when enabled.
- **Remediation priority** (rule-based, documented in the UI and report):
  - **urgent:** the CVE is in CISA KEV;
  - **high:** EPSS ≥ 10% or CVSS ≥ 9;
  - **medium:** EPSS ≥ 1% or CVSS ≥ 7;
  - **low:** otherwise.
- **UI:** stat tiles, source freshness and errors, CVE view (priority filter, KEV only, search), asset view, and a CVE panel (where installed, KEV due date, required action, NVD link).
- **Vulnerability Analyst agent:** runs deterministically on the hosts of an orchestration run.
- **SOC report:** the **Vulnerabilities** section is now filled.
- **Live (customer Wazuh):** first snapshot read 5,548 findings for 3,713 CVEs on 3 assets (224 critical, 3,825 high, 1,471 medium, 28 low); the read was complete.

## Threat Hunting (6b)

- **Read-only APIs only:**
  - Wazuh and Elastic: Lucene `query_string` on `_search`, leading wildcards disabled, 25 s server timeout, enforced time window;
  - Microsoft Sentinel: KQL through the Log Analytics query API, with the API-enforced `timespan`.
- **Not offered:** Splunk (SPL can write or send data) and QRadar.
- **Limits:** up to 500 rows per run; the connector must have a passing connection test.
- **Record:** every run is stored (query, window, status, first 200 rows) and audited (category `hunting`).
- **Saved hunts:** queries can be saved and reloaded.
- **Permission:** `threat_hunting.execute` (L2, Threat Hunter, SOC Manager).

## Tests

- Backend: **166 passed** (11 new tests, including NVD parsing/sync/dedup and AbuseIPDB blacklist/opt-in/private-IP/24 h re-check rules):
  - adapter mapping and paging;
  - TI lifecycle through the API, including dedup;
  - matching with RBAC, sightings and triage escalation;
  - the TI agent;
  - snapshot resolution and reactivation;
  - priority and KEV ordering;
  - hunting body safety, recording, RBAC, unsupported vendors, saved hunts.
- E2E: read-only checks of the catalogue, the connect form validation and the new pages. No external feed is contacted and no hunt is run against the customer SIEM.

## NVD and AbuseIPDB (added)

- **NVD:** requests are paced to NVD's published limits (one request per 6.5 s without a key, 0.7 s with one). Only CVE ids are sent. A CVE with no NVD record is marked `not_found` so it is not re-requested. When the SIEM has no CVSS for a finding, the NVD score is used, and the CVE panel shows the NVD record.
- **AbuseIPDB reputation checks** are off by default because they send IPs from your alerts to a third party. Results appear in the alert rail (**IP reputation**) and in the attack-graph entity panel. A score at or above the threshold (75% by default) also becomes an indicator, so it matches and escalates like any other indicator. A score is AbuseIPDB's crowd-sourced confidence, not a verdict.

## Plain HTTP for on-prem sources (MISP, OpenCTI)

MISP and OpenCTI accept `http://` as well as `https://`, because they often run locally without TLS. SIEM connectors stay HTTPS-only. Safeguards:

- **Local network only:** before the first request, the host is resolved. If any address it resolves to is public, the request is refused before the token is sent.
- **Declared internal networks:** a LAN on addresses outside RFC 1918 (for example `<lab-network>/16`, which is outside `172.16.0.0/12`) can be declared per connector under Advanced → *Internal networks*. These are CIDRs no broader than IPv4 /8 or IPv6 /32. Plain HTTP is then allowed to those addresses only; other public addresses are still refused.
- **No TLS options:** CA, TLS server name and certificate pin do not apply to `http://` URLs. No certificate probe is made.
- **Honest labelling:** the connection test reports **Transport: plain HTTP, NOT encrypted**, and the connector page shows an "Unencrypted HTTP" warning.

## Pending on the customer side

1. Create keys for the TI sources you want (abuse.ch, OTX, MISP or OpenCTI), then connect and test them in **Integrations → Threat Intelligence Sources**.
2. Enable **CISA KEV**, **FIRST EPSS** and **NVD (NIST)**. Outbound HTTPS to `www.cisa.gov`, `api.first.org` and `services.nvd.nist.gov` is needed. An NVD API key is recommended: with about 3,700 CVEs, the backfill takes about 4 days without one and about 10 hours with one.
2a. AbuseIPDB: create a free key, then decide whether to enable *Check public IPs seen in alerts* (outbound data). Outbound HTTPS to `api.abuseipdb.com` is needed.
3. When the Wazuh connector moves to the read-only `vexora` user, grant read on `wazuh-states-vulnerabilities-*` as well as `wazuh-alerts-*`, otherwise the vulnerability snapshot reports a permission error.
