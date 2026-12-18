# 09: Production hardening (Phase 9b)

## Audit log: hash chain

**What it is.** Audit entries were already append-only: the database rejects `UPDATE`, `DELETE` and `TRUNCATE`. They are now also **tamper-evident**:

- A `BEFORE INSERT` trigger serialises appends (advisory lock), numbers each entry (`seq`) and stores `row_hash = sha256(prev_hash | canonical row)`.
- The canonical row covers the ID, UTC time, category, action, outcome, actor, IP, user agent, request ID, resource and details.

**Verification**
- **Audit Logs → Verify integrity**, `GET /api/v1/audit/chain` (`audit.read`), or `vexora audit-verify` (exit code 1 on failure).
- It recomputes every hash in SQL and reports:
  - edited entries (content ≠ hash);
  - removed or inserted entries (broken link);
  - a missing start of the chain.
- It also shows the **chain head** hash.

**Existing entries** were chained in chronological order by the migration. On the lab instance: 3,233 entries, intact.

**Limit.** The chain lives in the same database, so a database owner could rebuild it entirely. Record the head hash outside VEXORA from time to time (ticket, SIEM, sealed report); a later verification must still extend it.

## Data retention

**General Settings → Data retention**: days to keep; 0 means keep forever. New installations start with the recommended periods; installations upgraded from before them keep 0 (keep forever) until an administrator applies them (**Use recommended periods**).

| Data | Recommended | Minimum | Notes |
|---|---|---|---|
| Audit log | 365 days | 90 days | Also enforced by the database. Only the oldest part of the chain is deleted; the hash of the last removed entry is recorded (`audit.retention_purge`, `anchor`) and verification continues from it |
| Resolved / false-positive alerts | 180 days | 30 days | Alerts linked to a case, incident or response action are kept while that exists |
| AI Copilot conversations | 90 days | 7 days | By last activity |
| Threat hunting results | 90 days | 7 days | Saved hunts are kept |
| Concluded / closed cases | 365 days | 90 days | With activity, alert links and AI analyses. A case linked to an incident is kept while the incident exists. Its alerts that were never closed then follow its verdict (false positive or resolved; `retention.case_alerts_closed`), unless they are in another kept case or an incident |
| Closed incidents | 730 days | 180 days | **Archive mode only** (never deleted without a copy). Incidents with evidence are always kept: evidence is immutable. Archived with timeline, tasks and links |
| Finished response actions | 730 days | 180 days | Kept while their alert belongs to a kept incident or an automatic unblock is still due |
| Operational logs | 90 days | 30 days | Connector syncs, AI calls, orchestrator runs (with steps and events), playbook and skill runs, sent / failed notification deliveries, schedule executions, detection matches |

Data is removed from the outside in, in this order: incidents, cases, response actions, alerts, then the rest. Removing an incident releases its cases, response actions and alerts to their own periods, so nothing still referenced disappears.

**How it runs**
- **Automatic:** the worker applies the periods once a day, coordinated across workers, and records `retention.checked` / `retention.purge`.
- **On demand:** `POST /api/v1/settings/retention/run` (`settings.manage`) or `vexora retention-run`.
- **Never purged:** incident evidence and stored objects are immutable.

**Archive before deleting (optional).** With *Archive to the storage provider before deleting* on, each run does, per dataset, batch by batch (up to 1,000 rows, at most 100 batches per dataset per run; the rest follows the next day):

1. select the oldest rows past the period;
2. write them as gzip-compressed JSON Lines: a header line (`vexora_archive`, dataset, rows, criteria), then one row per line with every column (Copilot conversations include their messages);
3. encrypt with AES-256-GCM (key derived from `VEXORA_SECRET_KEY`, object ID bound) and upload to the active storage provider as a stored object with purpose `archive`, key `archive/<xx>/<object id>`;
4. record a `retention_archives` row (dataset, rows, oldest and newest time, provider);
5. delete exactly those rows and commit.

The audit log is archived as the whole prefix up to the cutoff, then purged up to the last archived entry only, so the archived rows keep their hashes and can be checked against the chain anchor.

If no storage provider is enabled and tested, nothing is deleted (`retention.skipped`). If an upload fails, that dataset stops and its rows stay (`retention.purge` with outcome `failure` and the error). Archives are listed under Data retention and download decrypted, checked against their SHA-256 (`settings.manage`, `retention.archive_download` audited). There is no automatic restore into the database: the download is the data. An archive is not a backup. Keep `VEXORA_SECRET_KEY` and its keyring with your backups, or the archives cannot be decrypted. Do not delete archive objects in the bucket while VEXORA still lists them; delete them in VEXORA instead.

**Archive expiry and deletion.** *Delete archives after (days)* (`retention.archive_days`, 0 = keep forever, otherwise 30–3650) removes archives older than that period on the daily run: the blob is deleted from the storage provider first, then its record (`retention.archive_expired`). A single archive can be deleted from the list (`DELETE /api/v1/settings/retention/archives/{id}`, `settings.manage` plus the dataset's read permission, as for downloading; `retention.archive_delete` audited). If the provider cannot delete the blob, the record is kept and the deletion fails (retry later). A lifecycle rule that moves objects to a tier that needs a restore first (such as S3 Glacier) makes downloads fail until the object is restored.

**How audit deletion is limited.** The database allows `DELETE` on the audit log only inside the purge procedure (a transaction-local flag) and only for entries older than 90 days. Settings below the minimums are refused with 422.

## Rotating `VEXORA_SECRET_KEY`

The secret key derives the keys that encrypt:
- connector credentials;
- AI provider API keys;
- TOTP seeds;
- objects in storage providers (evidence, reports).

Rotation uses a key ring and needs no downtime:

1. Generate a new key (≥ 32 random characters). Set `VEXORA_PREVIOUS_SECRET_KEYS=<old key>` and `VEXORA_SECRET_KEY=<new key>`, then restart API and worker. Everything stays readable: decryption tries every key in the ring, and encryption uses the new one.
2. `vexora reencrypt --dry-run` lists what still uses an old key. `vexora reencrypt` rewrites it: secrets in the database, and objects in storage re-sealed in place. It is idempotent, so it is safe to repeat after an interruption.
3. When the dry run reports `old_key: 0` everywhere, remove `VEXORA_PREVIOUS_SECRET_KEYS` and restart.

Sessions do not depend on this key. Keep the old key in your password vault until step 3 is done.

## Gateway upload limit (fix)

The bundled nginx gateway capped request bodies at 2 MB, which would have refused evidence uploads (up to 50 MB). The evidence endpoint now accepts 55 MB and knowledge base documents (`/api/v1/knowledge`, up to 15 MB) 16 MB; every other API path keeps the 2 MB cap, because the API reads JSON bodies before it checks authentication.

- **Verified:** a 10 MB POST reaches the API on the evidence path and gets 413 elsewhere.
- **Timeouts:** API proxy timeouts are raised to 180 s for copilot answers and response actions.

## Application-level limits and startup guards

- **Request body cap in the API.** The API refuses request bodies over 2 MiB itself (`VEXORA_MAX_REQUEST_BODY_BYTES`), independent of the gateway or ingress in front of it: a declared `Content-Length` over the cap gets 413 before anything runs; a chunked body is cut off at the cap. Upload paths have the same larger caps as the gateway: incident evidence 55 MiB, knowledge documents 16 MiB, offline update bundles 8 GiB (each handler still checks its exact limit). Keep `vexora/api/body_limit.py`, `infrastructure/docker/gateway/nginx.conf` and the Helm `ingress.uploads` in step.
- **Unset environment means production.** `VEXORA_ENVIRONMENT` defaults to `production`, so the strict guards (secret strength and placeholders, secure cookies, Redis, API docs off) apply unless a deployment explicitly says `development` or `test`. The compose lab profile sets `development` explicitly (it serves plain http); set `production` for any shared installation. The API logs a warning at startup when it runs as `development`.
- **CORS.** `VEXORA_CORS_ORIGINS` entries must be exact `http(s)://` origins; `*`, wildcard patterns and `null` are refused at startup because CORS is always sent with credentials.
- **Outbound connections are pinned.** SIEM/TI connectors and agent-task webhooks connect to the address that was vetted by netguard (no DNS-rebinding window); the Host header and TLS server name stay on the configured name, and TLS verification is unchanged. The certificate probe (`POST /integrations/tls-probe`) refuses metadata, link-local, loopback and unspecified addresses and returns generic errors. The e-mail channel's SMTP host may not be a metadata / link-local address.
- **Compose network.** Docker assigns dynamic addresses only from `VEXORA_DOCKER_IP_RANGE` (default `172.30.10.128/25`), so no other container can take the gateway's fixed address (`VEXORA_GATEWAY_IP`, default `172.30.10.10`) that the API trusts for `X-Forwarded-For`. Changing the subnet means changing all three. An existing installation picks this up only when the network is recreated: `docker compose down` (without `-v`) and `docker compose up -d`.
- **Direct API port (compose).** `127.0.0.1:8000` exists for local tooling (`pnpm dev`). Requests on it bypass the gateway and share one address for per-IP limits; remove the mapping on shared hosts.

## Kubernetes / Helm

`infrastructure/helm/vexora` is a chart for the stateless tiers. PostgreSQL ≥ 15 and Redis are external (managed or your own HA setup).

**What it deploys**
- **API:** readiness `/health/ready`, liveness `/health/live`, optional HPA.
- **Worker:** several replicas are safe (leases and advisory locks).
- **Web:** optional HPA.
- **Services** and an **Ingress**: `/api` and `/health` go to the API, everything else to web. TLS is required. Request bodies are capped at 2 MB with a 180 s timeout, like the compose gateway: the API reads JSON bodies before it checks authentication, so large bodies are allowed only where they are needed. `ingress.uploads` renders one extra Ingress per upload endpoint on the same host with a larger limit (evidence `/api/v1/incidents/<id>/evidence`: 55 MB; knowledge documents `/api/v1/knowledge`: 16 MB). These use regex paths (`use-regex`, ingress-nginx); ingress-nginx then matches every path of the host as a regex, and the chart's prefix paths keep routing the same requests.
- A **pre-install / pre-upgrade migration Job:** Alembic, then registry sync, then bundled content.
- **PodDisruptionBudgets** and an optional **NetworkPolicy** (recommended, see below).
- **Hardened pods:** non-root UID 10001, no privilege escalation, all capabilities dropped, RuntimeDefault seccomp.
- **Secrets:** taken from an existing Secret (`existingSecret`) with `VEXORA_SECRET_KEY`, `VEXORA_DATABASE_URL`, `VEXORA_REDIS_URL` and optionally `VEXORA_PREVIOUS_SECRET_KEYS`. The chart never stores secrets in values.

```bash
docker build -t registry.example.com/vexora/api:1.0.0 apps/api
docker build -t registry.example.com/vexora/web:1.0.0 apps/web
kubectl create secret generic vexora-secrets -n vexora \
  --from-literal=VEXORA_SECRET_KEY=... --from-literal=VEXORA_DATABASE_URL=... \
  --from-literal=VEXORA_REDIS_URL=...
helm lint infrastructure/helm/vexora
helm upgrade --install vexora infrastructure/helm/vexora -n vexora \
  --set ingress.host=vexora.your.org \
  --set config.trustedProxies='{10.42.7.0/26}' \
  --set networkPolicy.enabled=true --set networkPolicy.ingressNamespace=ingress-nginx
```

**Trusted proxies (required with the Ingress).** `config.trustedProxies` lists the addresses that may set `X-Forwarded-For`, which the API uses as the client IP for the audit log and for the per-IP login, password-reset, SSO and firewall-feed rate limits.

- **Empty is refused.** With `ingress.enabled=true` and no trusted proxies, the chart fails to render. Every client would otherwise share the controller's address, and one client could exhaust those limits for everybody.
- **Only the ingress controller.** List the controller pods' IPs, or a CIDR that contains nothing but them (a dedicated ingress node pool or IP pool, or the controller's `hostNetwork` node IPs). **Do not use the cluster pod CIDR** (for example `10.244.0.0/16`): every pod in the cluster could then send a forged `X-Forwarded-For` directly to the API service, write any client IP into the audit log and evade the per-IP limits.
- **Enable the NetworkPolicy.** Set `networkPolicy.enabled=true` with `networkPolicy.ingressNamespace` set to the controller's namespace, and ideally `networkPolicy.ingressPodLabels` set to the controller pod labels, on a CNI that enforces NetworkPolicy (Calico, Cilium, ...). Only the controller can then reach the API and web pods. It is not on by default because the controller's namespace differs per cluster, and a wrong value would block all traffic.

Controller pod IPs change when pods are rescheduled. Pin them (an IP pool or a dedicated subnet for the controller) rather than listing current pod IPs by hand.

**Validation status:** the chart files are syntactically checked: valid YAML values, balanced template blocks. **`helm lint` / `helm template` and a real cluster install have not been run in this environment**, because Helm is not installed here. Run `helm lint` and a staging install before production.
