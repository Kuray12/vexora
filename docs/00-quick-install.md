# Quick install (Docker Compose)

From an empty server to the first sign-in in about 15 minutes. For Kubernetes, air-gapped
sites and the full production checklist, see the [README](../README.md#installation) and
[docs/09-hardening.md](09-hardening.md).

## Before you start

| | Minimum (lab / small SOC) | Recommended (production) |
|---|---|---|
| CPU / RAM | 4 vCPU / 8 GB | 8 vCPU / 16 GB |
| Disk | 50 GB | 200 GB+ SSD |
| OS | Linux with Docker Engine 24+ and Compose v2 (Docker Desktop is fine for a lab) | the same |
| Tools | `git` (or a copy of the source), `python3` (standard library only, for step 2), `curl` | |
| Network | Port **3080** reachable by the analysts; outbound to your SIEM / EDR / TI / LLM | TLS in front of port 3080 |

Check Docker:

```bash
docker version
docker compose version      # must print v2.x
```

Docker not installed yet? Follow <https://docs.docker.com/engine/install/> for your
distribution, then let your user run Docker without sudo:
`sudo usermod -aG docker $USER` (log out and in again).

## 1. Get the source

```bash
git clone https://github.com/Kuray12/vexora.git
cd vexora
```

Received a folder or zip instead? Copy it to the server and `cd` into it (the folder that
contains `docker-compose.yml`).

## 2. Generate the secrets

```bash
python3 infrastructure/scripts/generate_env.py
```

This creates `.env` with random database and Redis passwords and the master key
`VEXORA_SECRET_KEY`; the secrets are written to the file only, never printed.

- **Never commit `.env`** and keep a copy of it in a password vault: without
  `VEXORA_SECRET_KEY`, stored connector credentials, MFA seeds and evidence cannot be decrypted.
- The script refuses to overwrite an existing `.env`. Only use `--force` on a new installation
  with no data.

## 3. Start VEXORA

```bash
docker compose up -d --build
```

The first build takes 5-15 minutes. The `migrate` service creates the database schema and
loads the bundled content (Sigma library, analytics, playbooks, skills), then exits.

Check that everything is up:

```bash
docker compose ps                                 # postgres, redis, api: running (healthy)
                                                  # web, worker, gateway: running
                                                  # migrate: exited (0)
curl -fsS http://127.0.0.1:3080/health/ready      # ready
```

## 4. Create the first administrator

```bash
docker compose exec api vexora create-superadmin \
  --email admin@your.org --username admin --full-name "SOC Administrator" \
  --organization "Your Organization"
```

You are asked for the password twice. Rules: at least 12 characters, no leading or trailing
spaces, and it must not contain the username or the e-mail name. Prints
`Super Admin created: …` on success.

For scripted installs, pass the password on standard input instead of the prompt (keep it
out of your shell history):

```bash
docker compose exec -T api vexora create-superadmin --password-stdin \
  --email admin@your.org --username admin --full-name "SOC Administrator" < admin-password.txt
```

## 5. Sign in

Open **http://\<server\>:3080**, sign in with the account from step 4 and **enrol MFA**:
user menu → **Account & security** → **Multi-factor authentication** (when MFA is required,
the enrolment screen appears right after sign-in). Then, in this order:

1. **Integrations → SIEM Connectors:** connect your SIEM. A connector stays disabled until a
   real connection test passes.
2. **Integrations → LLM Providers:** Claude, an OpenAI-compatible endpoint or a local Ollama.
3. **Integrations → Threat Intelligence Sources:** MISP, OpenCTI or the public feeds.
4. **Administration → Users / Roles:** analyst accounts.
5. **Detection Engineering → Library:** enable the rules that match your data.

## Optional services

Start them only when you need them:

| Service | Start | What for |
|---|---|---|
| Syslog receiver | `docker compose --profile syslog up -d syslog` | Firewalls and network devices that send syslog, UDP/TCP 514 ([syslog-ingestion.md](syslog-ingestion.md)) |
| Skill sandbox | `docker compose --profile sandbox up -d sandbox` | Skills with code steps ([ai-skills.md](ai-skills.md)) |
| Updater | `docker compose --profile updater up -d --build updater` | One-click updates from **Administration → System & Updates**: new commits of this Git checkout (git mode), or signed releases ([10-maintenance-and-updates.md](10-maintenance-and-updates.md#git-mode-installations-cloned-from-a-git-repository)) |

## Before going to production

- Put TLS in front of port 3080 (reverse proxy or load balancer).
- In `.env`: `VEXORA_ENVIRONMENT=production`, `VEXORA_COOKIE_SECURE=true`,
  `VEXORA_ENABLE_DOCS=false`, then `docker compose up -d`.
- Set the public URL (the HTTPS address users and firewalls reach) under **Integrations →
  Notifications**, and the data-retention periods under **Administration → General Settings**.
- Schedule a database backup (see [README → Backup & restore](../README.md#backup--restore)).
- The rest of the checklist: [docs/09-hardening.md](09-hardening.md).

## Troubleshooting

| Symptom | Check |
|---|---|
| `permission denied … docker.sock` | Your user is not in the `docker` group (see *Before you start*), or use `sudo` |
| `Pool overlaps with other one on this address space` | Another Docker network uses 172.30.10.0/24. Set `VEXORA_DOCKER_SUBNET` (e.g. `10.213.10.0/24`), `VEXORA_DOCKER_IP_RANGE` (its upper half, e.g. `10.213.10.128/25`) and `VEXORA_GATEWAY_IP` (outside that range, e.g. `10.213.10.10`) in `.env`, then `docker compose up -d` again |
| `pull access denied for vexora-api` | Harmless on older copies: the image is built locally, not pulled. Current `docker-compose.yml` sets `pull_policy: never` on the services that reuse it |
| `.env already exists` | An installation already exists here. Keep its `.env`; do not use `--force` on a server with data |
| Port 3080 already in use | Set another port in `.env`: `WEB_PORT=8443`, then `docker compose up -d` |
| `api` or `worker` never starts | `docker compose logs migrate` (a failed migration blocks both) |
| `/health/ready` fails | `docker compose logs api --tail 100`; the database and Redis must be healthy in `docker compose ps` |
| The page loads but sign-in fails over plain HTTP | `VEXORA_COOKIE_SECURE=true` needs HTTPS; use `false` only for a lab without TLS |

## Stop / remove

```bash
docker compose stop          # stop, keep everything
docker compose down          # remove containers, keep the data volumes
docker compose down -v       # DELETES ALL DATA (database, evidence, settings)
```
