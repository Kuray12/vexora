# Phase 9a: Object storage, case evidence and the remaining report sections

## Storage Providers (Integrations → Storage Providers)

VEXORA can keep incident evidence and generated reports in **S3-compatible object storage**. Supported providers:

- Amazon S3
- MinIO (self-hosted)
- Wasabi
- Cloudflare R2
- Backblaze B2
- any other S3-compatible service

**Setup:** pick the provider, enter the endpoint (except AWS), bucket, region and a bucket-scoped access key.

**Connection test:** the test checks the bucket, then writes, reads back and deletes a probe object. Only a passing test allows the provider to be enabled. The provider is re-tested every hour.

**One active provider.** Enabling a second one is refused until the first is disabled. A provider that holds objects cannot be deleted, because the evidence would become unreadable.

**Client-side encryption.** Every object is encrypted by VEXORA before upload:
- AES-256-GCM, with a key derived from the platform secret;
- the object ID is bound as associated data, so an object cannot be swapped for another.

The provider only ever holds ciphertext.

**Integrity.** The SHA-256 of the plaintext is recorded at write time and checked on every read. A tampered, swapped or corrupted object is refused.

**TLS** is always verified: the system trust store, or a private CA (PEM) for self-hosted MinIO. Endpoints must use https.

**Without a provider**, objects stay in PostgreSQL, as reports did before. Objects already stored remain readable from wherever they were written.

**Implementation:** the AWS SDK (boto3) S3 API, with path-style addressing optional.

**Validation status:** tested with an in-memory S3 stub (put/get/delete, encryption, integrity, single-active and in-use rules). Not yet run against a live MinIO or S3 bucket.

## Cases: evidence and approval history (Incidents)

The planned "Cases" module is delivered inside **Incidents**: an incident is the case record. Notes, tasks, assignments, links and handover already existed; this phase adds the two missing parts.

**Evidence**
- Files of up to 50 MB can be uploaded with a description; this needs `incidents.update`.
- **Immutable.** A database trigger refuses `UPDATE`/`DELETE` on evidence records, and stored objects can never be changed.
- Every upload and download is **audited**, and the upload appears in the incident activity.
- **Downloads** need `incidents.read`. They are checked against the SHA-256, sent as `application/octet-stream` with `attachment` and `nosniff` (never rendered in the browser), and carry an `X-Content-SHA256` header.
- File names are sanitised.

**Response approvals.** The incident shows the approval history of the response actions taken on its alerts: requester, reason, reviewer, decision note, executor, error, and the payload hash.

The separate "Cases" navigation entry is removed.

## SOC Operations report

All nine sections now contain real data. Only **Alerts** still waits for a SIEM connector.

| Section | Contents |
|---|---|
| **Cases** | cases active in the period, evidence files added, open cases without an owner; per case: evidence count, notes, open tasks, age |
| **Response Actions** | requested / succeeded / failed / undo; by type and by target system; failed actions with their error |
| **Approvals** | decisions, rejections, justified self-approvals, waiting now, median time to decision; decision table with reviewer and note |

New PDFs are written to the active storage provider when one is configured.

## Tests

- **Backend:** 245 passed. New `tests/test_storage.py`:
  - encryption binding and tamper detection;
  - the S3 connection test;
  - encrypted put/get through the active provider;
  - the single-active-provider rule;
  - evidence upload, download, sanitising, RBAC, audit and database immutability.

  `tests/test_reports.py` now expects the three sections to be filled.
- **E2E (read-only):** storage catalogue; reports (all sections available). No evidence is uploaded to the customer instance, because evidence cannot be deleted.

## Remaining

- **AI Copilot (platform-wide)**: the next phase.
- **Phase 9b hardening:** audit hash chain, retention and purge procedure, `VEXORA_SECRET_KEY` rotation (which also re-encrypts credentials and objects), Kubernetes / Helm.
