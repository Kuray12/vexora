# AI Skills: agents running skills, skill registry, code steps in a sandbox

Code: `apps/api/vexora/ai_intelligence/skills/` · UI: **AI Settings → AI Skills / Skill Marketplace**

The base model of skills is described in [history/phase-7-report.md](history/phase-7-report.md).
In short:

- A skill is a declarative manifest whose steps call read-only VEXORA tools.
- A static review checks every manifest. Privileged permissions are refused.
- Signed packages come from trusted Ed25519 publishers.
- The permissions of the person running a skill are intersected with what its tools need.
- Steps and runs have limits, and every action is audited.

This document covers three later additions. Each keeps that model.

## 1. Orchestrator agents run assigned skills

**What happens.** An administrator assigns an enabled *tool* skill to orchestrator agents under
**AI Skills → Run by agents on alert entities → Change**. Tool skills come from VEXORA, from a
signed package, or are custom. This uses the same assignment (`PUT /skills/{id}/agents`,
`skills.manage`, audited) that instruction skills (SKILL.md) use to guide agents.

When an assigned agent runs an orchestration step:

1. Before its own handler, the agent runs those skills on an entity of the alert being
   processed (`skills/auto.py`). The input is filled from the run's alerts (primary alert
   first), then from the trigger's entities:

   | Skill input type | Alert entity types |
   |---|---|
   | `indicator` | ip, domain, url, file_hash |
   | `ip` | ip |
   | `host` | host |
   | `user` | user |

   A skill needs other required inputs, or no entity fits? It is recorded as *skipped*.
2. The results go into the step output (`skill_runs`, summary without outputs) and into an
   orchestration event (`skills_run`).
3. For the **Triage Analyst** and **Investigation Analyst**, the outputs of successful runs also
   go into the evidence the model sees (`skill_results`). They are pseudonymised like alert
   entities. The model is told they are context, not citable evidence ids.

**Permissions: the orchestrator is a system actor.** It has a fixed set of permissions
(`ORCHESTRATOR_PERMISSIONS`) and tools (`ORCHESTRATOR_TOOLS`):

| Allowed | Never allowed |
|---|---|
| `ti.lookup`, `ti.ip_reputation` (threat_intel.read) | `siem.find_value`, `siem.query` (threat_hunting.execute): SIEM queries stay a human/hunt decision |
| `alerts.search` (alerts.read) | `ai.summarize` (ai.execute): no extra billed AI calls; the agent's own model call sees the results |
| `entity.profile` (attack_graph.read) | `sandbox.python`: code steps never run automatically |
| `vulns.asset` (vulnerabilities.read) | |

The skill engine still intersects permissions:

- a **required** step outside this set refuses the whole run (recorded, audited);
- an **optional** step outside it is skipped, and the reason is recorded.

The assignment API refuses skills that agents cannot run. The skill card says why.

**Limits.**

- At most 3 skill runs per step and 6 per orchestration run.
- The skill phase gets at most 60 s, and at most half the step timeout. It counts towards the
  step's own timeout.
- Each run keeps the engine's limits (45 s per step, output ≤ 40 KB). At most 6 KB per run is
  passed to the model.
- A retried step reuses earlier runs with the same skill and input instead of running again.

**Linking and audit.** Each run is stored with:

- `triggered_by = orchestrator`;
- `orchestration_run_id` and `orchestration_step_seq` (migration `b7e2c9d4a1f0`);
- `origin_alert_id`, the primary alert;
- no user.

Runs are audited as `skill.run` with the orchestration run id. Refused runs are audited with
outcome `failure`. A failing or refused skill **never fails the step**. List the runs with
`GET /skills/runs?orchestration_run_id=…`.

## 2. Remote skill registry

**Configuring it.** An administrator (`skills.manage`) sets an https URL under
**Skill Marketplace → Advanced → Skill registry** (`PUT /skills/registry`, audited as
`skills.registry_configure`). There is no default registry. The URL is stored in
`system_settings` (key `skills_registry`). Index format:

```json
{"schema_version": 1, "name": "Partner registry", "packages": [
  {"key": "acme.ioc", "version": "1.2.0", "title": "IOC triage", "description": "…",
   "publisher_key_id": "<32 hex, as printed by vexora skill-keygen / key_id of the package>",
   "download_url": "packages/acme.ioc-1.2.0.json",
   "sha256": "<sha256 of the package file>"}]}
```

A package file is exactly what `vexora skill-sign` writes: `{manifest, signature, key_id}`.

**Fetching.**

- Only https, with verified TLS and 10 s timeouts.
- `netguard.check_not_metadata` is checked on every URL.
- Redirects are followed only on the same scheme, host and port, at most 3 times.
- Size limits: index 1 MB, package 512 KB.
- Downloads must be on the registry's own host.

**Listing.** `GET /skills/registry/packages` needs `skills.read`. It shows every package with
its trust state: whether the key belongs to an active trusted publisher, and whether the package
is installed, an update, or uses a key already taken by another skill. Packages from untrusted
publishers are listed, but they cannot be installed.

**Installing.** Install needs `skills.manage`, as for signed package files. First
`POST /skills/registry/inspect` shows the review, then `POST /skills/registry/install`. VEXORA:

1. downloads the package;
2. checks the sha256 of its bytes against the index;
3. checks that its key id and its manifest key and version match the index entry;
4. verifies the Ed25519 signature against the trusted publisher (the same path as a package
   file);
5. runs the static review;
6. requires the administrator to accept the permissions.

The install is audited as `skill.install_registry`, with the registry URL, the download URL and
the package sha256.

## 3. Code steps in an isolated sandbox runner

The Docker socket is still **never** mounted. Code runs in a separate, optional container that
VEXORA does not control.

### The `sandbox.python` step

`with: {code, input, timeout}`:

- **`code`**: a literal in the manifest. It may not contain references and is at most 20,000
  characters. It may import only pure-computation standard-library modules (json, re, math,
  statistics, datetime, ipaddress, hashlib, base64, collections, …). No `os`, `sys`, `socket`,
  `subprocess` or `ctypes`, no `open`, `eval` or `exec`, no `__import__`, no dunder attributes.
- **`input`**: may reference inputs and earlier steps. The code receives it as `INPUT` and sets
  `RESULT`.
- **`timeout`**: 1 to 30 s.

The static review lists the step under **"Runs code in the sandbox"**.

**Allowed sources.** Code steps are accepted only:

- in **signed** packages from trusted publishers;
- in **custom** skills, which stay disabled until someone with `skills.manage` enables them.

VEXORA, community and SKILL.md sources are refused at install. The engine refuses code from any
other source at run time.

**Without a runner.** If no runner is alive (no fresh `heartbeat.json`), the step fails with
"sandbox runner not available". Enabling such a skill returns a warning. **Skill Marketplace →
Advanced → Sandbox runner** shows the status (`GET /skills/sandbox/status`).

### Protocol

Only files on a shared volume (`VEXORA_SANDBOX_DIR`, compose volume `sandbox`):

1. The API or worker writes `jobs/<id>/job.json`. The directory is renamed into place.
2. The runner (`vexora sandbox-runner --dir /sandbox`) claims one job at a time by renaming it,
   reads it, and deletes it from the shared volume.
3. The runner executes the job and writes `results/<id>.json` atomically.
4. The API or worker polls with a timeout, checks that the result names its job, and deletes
   it.

The API and worker never execute skill code.

### Execution in the runner (`execute_job`)

- A child process `python -I -S -B`.
- A per-job working directory in `/tmp` (tmpfs).
- A minimal environment.
- stdin = the input JSON. stdout = `RESULT` as JSON, at most 64 KB. `print()` goes to stderr.
- A wall-clock timeout that kills the process group.
- rlimits on Linux: CPU seconds, address space 512 MB, file size, open files, no core dumps.
- An audit hook in the child refuses sockets, processes, ctypes and file access outside the job
  directory (reads of the standard library are allowed). This is defence in depth. **The
  isolation boundary is the container.**

### The container (`docker compose --profile sandbox up -d sandbox`)

- `network_mode: none`
- `read_only: true`
- `tmpfs /tmp` (noexec, 64 MB)
- `cap_drop: [ALL]`
- `no-new-privileges`
- user 10001
- `pids_limit: 64`, 768 MB memory, 1 CPU
- `runtime: ${VEXORA_SANDBOX_RUNTIME:-runc}`. Set `runsc` to use gVisor (install and register
  gVisor first).

The runner gets no secrets and no database.

### Helm

Set `sandbox.enabled=true` (disabled by default). You also need `sandbox.existingClaim`: a
**ReadWriteMany** PVC that the API, worker and sandbox pods share. Create it with an
NFS/CephFS/EFS-type storage class; the chart does not create it. The runner pod gets:

- a deny-all NetworkPolicy (your CNI must enforce it);
- no service account token;
- a read-only root file system and no capabilities;
- an in-memory `/tmp`;
- optionally `sandbox.runtimeClassName` (gVisor/Kata).

### Limitations

- **The runner is shared by all jobs.** Jobs run one at a time and are removed from the shared
  volume before they run. Even so, a pending job of another run is readable to the runner's
  user while it waits. Only the audit hook keeps a script from reading or tampering with it, and
  the hook is not a security boundary.
- **Code steps are for trusted code.** That is code from a trusted publisher, or written
  in-house and enabled by an administrator. They are not for untrusted code.
- **What was tested.** The job execution was tested on Windows and in a hardened Linux
  container (`python:3.13-slim` with the compose flags). The compose service itself was not
  started under gVisor.
