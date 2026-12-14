# 11: Setting up the release pipeline and the nodes (one time)

> **Scope:** this pipeline runs on **GitHub Actions** (`.github/workflows/release.yml`) with images on
> ghcr.io. On GitLab, `.gitlab-ci.yml` covers lint, tests and image builds; the signed release
> pipeline has not been ported to GitLab yet. Replace `<github-owner>` with the organisation or
> account that owns the release repositories.

This turns on the signed update channel described in [10](10-maintenance-and-updates.md). After setup, releasing a version is `git tag vX.Y.Z && git push --tags`.

## Part A: GitHub (Clarus-IT)

### A1. Release signing key (done once, keep it safe)

The key pair was generated with `release.py keygen`:

- **Private key:** kept outside the repository by the release owner (never committed).
  1. Store it in your password vault.
  2. Put its full text into the GitHub secret `RELEASE_SIGNING_KEY` (A4).
  3. Delete the local file afterwards.

  Anyone holding this file can sign releases that every node will install.
- **Public key:** `apps/api/vexora/core/system/release_keys/clarus-it-2026.pub`. It is committed, and every image built from now on trusts it.

### A2. Update feed: a small **public** repository

The feed holds only signed manifests (versions, notes, image references), no code and no secrets. A public repository with GitHub Pages hosts it for free, even though the main repository stays private.

1. Create a **public** repository, for example `<github-owner>/vexora-updates`, with a README.
2. **Settings → Pages → Deploy from a branch → `main` / root.**
3. Feed URL for the nodes: `https://<github-owner>.github.io/vexora-updates`. Nodes read `stable.json` and `beta.json` there.

### A3. Token allowed to publish the feed

1. Go to **GitHub → Settings → Developer settings → Fine-grained tokens → Generate**.
2. Set the scope to **only** `vexora-updates`, with permission **Contents: Read and write**, and an expiry of up to 1 year.
3. Copy the token. It goes into the secret `FEED_PUSH_TOKEN`.

### A4. Settings of the main repository (`vexora-ai-cares-cit`)

**Settings → Secrets and variables → Actions**

| Type | Name | Value |
|---|---|---|
| Secret | `RELEASE_SIGNING_KEY` | Content of `vexora-release.key.pem` (from A1) |
| Secret | `FEED_PUSH_TOKEN` | The token (from A3) |
| Variable | `FEED_REPO` | `<github-owner>/vexora-updates` |
| Variable | `RELEASE_PIPELINE` | `enabled` |

**Approval gate:** **Settings → Environments → New environment `release`**.
1. Under **Required reviewers**, add yourself (and a second person if possible).
2. Restrict deployment to tags `v*`.

No release is signed until a reviewer approves the run.

**Images:** these go to `ghcr.io/<github-owner>/vexora-api|web|updater` using the built-in `GITHUB_TOKEN`; nothing to configure. They are private while the repository is private.

## Part B: each node (client installation)

### B1. Registry access (read only)

1. Create a **classic token** with only `read:packages` (one per client, so it can be revoked per client).
2. On the node, log in once:

   ```bash
   echo <token> | docker login ghcr.io -u <github-owner> --password-stdin
   ```

The updater reads this login read-only from `~/.docker` of the user that runs `docker compose`
(set `VEXORA_REGISTRY_AUTH_DIR` if it lives elsewhere). Run `docker login` as that same user.

### B2. Configuration

Add to the node's `.env`:

```bash
VEXORA_UPDATE_FEED_URL=https://<github-owner>.github.io/vexora-updates
```

### B3. Updater agent

```bash
docker compose --profile updater up -d updater
```

Check **Administration → System & Updates**:
- **Updater: Running**;
- **Trusted release keys** shows `3465c127a164be72`;
- **Check for updates** works.

### B4. Policy

Leave **Install automatically: never** until the first update has been done by hand on this node. Then choose **security releases** with a maintenance window (UTC) that suits the client.

## Part C: every release (routine)

1. **Prepare.** Update `CHANGELOG.md` (new section with `Severity: bugfix|security|feature`) and `VERSION`.
2. **Rehearse on the beta channel.** Set `VERSION` to `X.Y.Z-rc.1`, then `git tag vX.Y.Z-rc.1 && git push --tags`.
   - CI runs every gate: tests, then the upgrade test from the previous release, then your approval, then build and signing.
   - The release lands in `beta.json` and is marked *pre-release* on GitHub.
   - Install it on the **lab node** (channel `beta`) and check it.
3. **Release to stable.** Set `VERSION` to `X.Y.Z`, then `git tag vX.Y.Z && git push --tags`. It lands in `stable.json`, and client nodes see it within 6 hours (or with **Check for updates**).
4. **Air-gapped clients:** send them `vexora-X.Y.Z-offline.tar` from the GitHub release.

## What protects the nodes (summary)

| Risk | Protection |
|---|---|
| A broken build reaches clients | Full test suite, then an **upgrade test from the previous release** on a real database. A failure stops the pipeline |
| Someone signs a release by mistake or maliciously | Signing only runs after a **required reviewer** approves; the key lives only in the protected environment and your vault |
| Feed or registry tampered with | Nodes accept only manifests signed by the key in their image, and images whose ID matches the signature |
| An update starts on a sick node | Pre-flight checks: disk space, database ready, current version healthy. Otherwise nothing is touched |
| The new version fails | Backup first, migrations while the old version keeps serving, health check, **automatic rollback**, and a database restore if the old version is unhealthy too |
| Surprise downtime | Installs are manual by default; automatic installs only inside the maintenance window. The switch takes about a minute |
| A new release breaks every client at once | Beta channel first; each client chooses its channel and policy |

Limit: a rollback after a migration relies on the expand/contract rule (docs/10, section 6). The upgrade test and code review must enforce it; a release that removes or renames columns must state `min_upgrade_from` and be rehearsed on beta first.
