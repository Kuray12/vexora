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

**General Settings → Data retention**: days to keep. 0 means keep forever, which is the default for everything.

| Data | Minimum | Notes |
|---|---|---|
| Audit log | 90 days | Also enforced by the database. Only the oldest part of the chain is deleted; the hash of the last removed entry is recorded (`audit.retention_purge`, `anchor`) and verification continues from it |
| Resolved / false-positive alerts | 30 days | Alerts linked to an investigation, incident or response action are always kept |
| AI Copilot conversations | 7 days | By last activity |
| Threat hunting results | 7 days | Saved hunts are kept |

**How it runs**
- **Automatic:** the worker applies the periods once a day, coordinated across workers, and records `retention.checked` / `retention.purge`.
- **On demand:** `POST /api/v1/settings/retention/run` (`settings.manage`) or `vexora retention-run`.
- **Never purged:** incident evidence and stored objects are immutable.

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

The bundled nginx gateway capped request bodies at 2 MB, which would have refused evidence uploads (up to 50 MB). The evidence endpoint now accepts 55 MB; every other API path keeps the 2 MB cap.

- **Verified:** a 10 MB POST reaches the API on the evidence path and gets 413 elsewhere.
- **Timeouts:** API proxy timeouts are raised to 180 s for copilot answers and response actions.

## Kubernetes / Helm

`infrastructure/helm/vexora` is a chart for the stateless tiers. PostgreSQL ≥ 15 and Redis are external (managed or your own HA setup).

**What it deploys**
- **API:** readiness `/health/ready`, liveness `/health/live`, optional HPA.
- **Worker:** several replicas are safe (leases and advisory locks).
- **Web:** optional HPA.
- **Services** and an **Ingress**: `/api` and `/health` go to the API, everything else to web. TLS is required. The body size is 55 MB for evidence, with a 180 s timeout.
- A **pre-install / pre-upgrade migration Job:** Alembic, then registry sync, then bundled content.
- **PodDisruptionBudgets** and an optional **NetworkPolicy**.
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
  --set ingress.host=vexora.your.org --set config.trustedProxies='{10.244.0.0/16}'
```

Set `config.trustedProxies` to the ingress controller's pod CIDR, otherwise audit entries record the controller's address instead of the client's.

**Validation status:** the chart files are syntactically checked: valid YAML values, balanced template blocks. **`helm lint` / `helm template` and a real cluster install have not been run in this environment**, because Helm is not installed here. Run `helm lint` and a staging install before production.
