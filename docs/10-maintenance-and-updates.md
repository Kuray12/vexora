# 10: Maintenance, releases and updates

> One-time setup of GitHub and the nodes: [11-release-pipeline-setup.md](11-release-pipeline-setup.md).

VEXORA runs in the client's environment, and Clarus-IT has **no access to it**. Updates therefore travel one way, from Clarus-IT to the client, and are **pulled by the platform**:

```
 Clarus-IT                                     Client environment (no inbound access)
 ─────────                                     ──────────────────────────────────────
 git tag vX.Y.Z ─► CI release workflow         VEXORA API / worker
   build images ─► container registry ◄─pull── updater agent ── backup ▸ migrate ▸ switch
   sign manifest (Ed25519)                        ▲                ▸ health ▸ rollback
   publish feed ─► https://…/stable.json ◄─────── check (outbound HTTPS, every 6 h)
   offline bundle ─► delivered by hand ──────────► upload in System & Updates (air-gapped)
 support bundle ◄── sent by the client administrator ◄── Download support bundle
```

**What the client needs**
- Outbound HTTPS to the feed URL and to the container registry. Nothing inbound.
- **Air-gapped clients:** neither. They use offline bundles.

## 1. What the client sees: Administration → System & Updates

- **Version panel:** the running version, the channel, and the last check. **Check for updates** contacts the feed now.
- **Update available:** version, severity (security / bugfix / feature), release notes and the upgrade path. **Install** asks the updater to install it.
- **Update history:** every install with its steps (verify, images, backup, migrate, switch, health) and, if it failed, the rollback.
- **Update policy:**
  - channel (`stable` / `beta`);
  - install automatically: never / security releases only / all releases;
  - maintenance window (UTC).

  Automatic installs need the updater running and happen only inside the window.
- **Offline update:** upload the signed `.tar` bundle supplied by Clarus-IT.
- **Download support bundle:** for bug reports (section 5).

The footer shows the running version on every page.

## 2. Why an update can be trusted

**Signed releases**
- Every release is a manifest signed with the Clarus-IT **Ed25519 release key**.
- The manifest pins each image by **image ID** (the sha256 of its configuration), so a tag that was moved or tampered with in a registry is refused.
- The public key ships **inside the image** (`apps/api/vexora/core/system/release_keys/*.pub`). Changing the feed URL cannot make a platform accept foreign releases.

**Independent checks**
- The API verifies the signature, and so does the **updater, independently**.
- The updater also checks: the version is newer, the upgrade path (`min_upgrade_from`), and that each pulled or loaded image ID equals the signed one.
- Unsigned or unknown-key entries in a feed are listed as "ignored untrusted releases" and are never offered.
- The updater compares against the **newest** version it can establish: `VEXORA_VERSION` in `.env`, the version the running API container reports, and the version the API recorded in the job. If none is known it refuses to update (it never assumes `0.0.0`).

**Feed freshness (signed expiry)**
- `release.py feed --key …` (and `release.py refresh --channel … --key …`) adds a signed freshness statement to the feed: `{"freshness": {"statement": {"product", "channel", "issued_at", "expires"}, "signature", "key_id"}}`, valid 14 days by default (`--valid-days`).
- When a feed carries it, the platform refuses the feed if the signature does not verify, it names another channel, it has **expired**, it is dated in the future, or it is **older than a statement already seen** (rollback). A feed host can therefore no longer freeze an installation on a stale feed that hides a security release. Once a signed feed was seen, a feed without the statement is refused too.
- Re-publish the feed (`refresh`) well before it expires, or every installation reports "the update feed expired".
- Feeds without the statement keep working; the check result then carries `feed_signed: false` and a warning.
- The feed is downloaded as a stream and abandoned as soon as it exceeds 2 MB.

## 3. How an update is installed: the updater agent

The updater (`apps/updater`) is an opt-in compose service. It is the only component with Docker access and it has no network ports:

```bash
docker compose --profile updater up -d updater
```

| Step | What happens | On failure |
|---|---|---|
| verify | Signature, version, upgrade path | Nothing changed |
| images | `docker pull` (or `docker load` of the offline bundle); IDs must match | Nothing changed |
| backup | `pg_dump` into the `updates` volume (last 5 kept) | Nothing changed |
| migrate | Alembic with the **new** image while the old containers keep serving | `.env` restored; the old version keeps running |
| switch | api, worker, web recreated on the new images | Rollback |
| health | The API must be healthy on the new image within 4 min | Rollback |
| rollback | Previous images restored | If the previous version is not healthy either, the backup is restored |

The updater changes only the image lines and `VEXORA_VERSION` in `.env`; all other settings and secrets stay as they are. The API and updater communicate only through files in the shared `updates` volume.

Offline bundles must be **uncompressed** tar files (as `release.py bundle` writes them); compressed uploads are refused. After the job, successful or not, the updater deletes the uploaded bundle and the `images.tar` it extracted from it (the images are in the Docker store by then; a failed bundle has to be uploaded again).

**If a client does not allow a Docker-socket container**
- Run the same procedure from the host: `python3 apps/updater/updater.py apply <job.json>` (needs python3 with cryptography and the docker CLI).
- Or apply the release manually: pull the images, set the image lines in `.env`, then `docker compose run --rm migrate` and `docker compose up -d`.
- The page still shows available updates.

### Git mode: installations cloned from a Git repository

An installation made with `git clone` (Quick Install) is updated from its repository
instead of a signed feed. The updater detects the checkout and switches to git mode by
itself; **Administration → System & Updates** then shows the installed commit, the new
commits on the branch and an **Install update** button.

| Step | What happens | On failure |
|---|---|---|
| fetch / verify | `git fetch`; the target must be the fetched branch head, a fast-forward of the installed commit, and the checkout must have no hand-made changes | Nothing changed |
| checkout | `git merge --ff-only` | |
| build | `docker compose build api web` on the server (a few minutes) | Previous commit restored; running containers untouched |
| backup | `pg_dump` into the `updates` volume (last 5 kept) | Previous commit restored |
| migrate | Alembic with the new image while the old containers keep serving | Previous commit restored |
| switch / health | api, worker, web (and syslog, sandbox when running) recreated; API healthy within 4 min | Previous commit and images restored; database restored if the old version is unhealthy too |

**Setup on the server (once)**, in the installation folder:

1. A **private repository** needs read access from the server. Recommended: a read-only
   deploy key (GitHub: repository → Settings → Deploy keys, *Allow write access* off):

   ```bash
   ssh-keygen -t ed25519 -N "" -f ~/.ssh/vexora_deploy        # add ~/.ssh/vexora_deploy.pub as deploy key
   ssh-keyscan github.com >> ~/.ssh/known_hosts
   git remote set-url origin git@github.com:<owner>/<repo>.git
   GIT_SSH_COMMAND="ssh -i ~/.ssh/vexora_deploy" git fetch     # must work without a password
   ```

   The updater reads `~/.ssh/vexora_deploy` and `~/.ssh/known_hosts` read-only
   (`VEXORA_GIT_SSH_DIR`, `VEXORA_GIT_SSH_KEY` to change). A public repository needs nothing.
2. Start the updater: `docker compose --profile updater up -d --build updater`.
3. Open **System & Updates** → **Check for updates** (it also checks by itself every 30 minutes).

Rules: never edit tracked files on the server (the update refuses a dirty checkout; put
settings in `.env`), and do not commit on the server. `VEXORA_UPDATE_BRANCH` selects the
branch (default `main`). Automatic installation ("every new commit") follows the update
policy window. When `apps/updater` itself changes, restart it afterwards with the command
of step 2. Anyone who can push to the branch can deploy to the server: protect the branch
and use two-factor authentication on the accounts with write access.

**Signed commits (recommended, opt-in).** Put an ssh-keygen *allowed signers* file next to
the deploy key, e.g. `~/.ssh/allowed_signers` with one line per maintainer
(`alice@example.com ssh-ed25519 AAAA…`), and set
`VEXORA_GIT_ALLOWED_SIGNERS=/host-ssh/allowed_signers` in `.env`. The updater then runs
`git verify-commit` on **every** commit between the installed and the target commit (at most
500) and refuses the update if any is unsigned or signed by a key that is not listed. Sign
commits with `git config gpg.format ssh` and `git config user.signingkey ~/.ssh/id_ed25519.pub`
(`git commit -S`); commits merged in the GitHub web UI are signed by GitHub's key, add it too
if you merge there. The check result shows `signatures: verified | unverified | not_configured`.

**Automatic installation in git mode** (`auto_install = all`) only installs commits whose
signatures were **verified**. Without `VEXORA_GIT_ALLOWED_SIGNERS` git updates are never
installed unattended; an administrator can still install them with the button.

**Kubernetes:** use GitOps (Argo CD / Flux) or `helm upgrade` with the image tags of the release. The chart's pre-upgrade hook runs the migrations.

## 4. Releasing (Clarus-IT)

**Versioning:** [SemVer](https://semver.org).
- **PATCH (x.y.Z):** bug and security fixes only, safe for automatic installation.
- **MINOR (x.Y.0):** new features, backward compatible.
- **MAJOR:** breaking change; set `min_upgrade_from` and describe the path.

**Source of truth**
- The single source of the version is `VERSION`. It is baked into the images (`VEXORA_VERSION`), shown in the API and UI, and checked by the release workflow against the git tag.
- `CHANGELOG.md` has one section per version. The release tool uses that section as the release notes, and its `Severity:` line (security / bugfix / feature) as the release severity.

**Branches:** `main` (next minor), `release/x.y` (maintained line), `hotfix/<issue>`.

**Routine release**
1. Merge to `main`, with CI green (`.github/workflows/ci.yml`).
2. Bump `VERSION`, move the `[Unreleased]` notes under the new version and add `Severity:`.
3. `git tag vX.Y.Z && git push --tags`. The release workflow then:
   - builds and pushes the images;
   - signs the manifest (the key is held in a protected CI environment that needs a reviewer);
   - updates `stable.json`;
   - attaches the offline bundle.
4. Publish `dist/feeds/stable.json` to the update URL. Any static HTTPS host works (S3/CloudFront, nginx, GitHub Pages).

**Hotfix for clients on 1.4.x while `main` is at 1.5**
1. Branch `hotfix/…` from `release/1.4`, fix, and add a test that reproduces the bug.
2. Release 1.4.Z with `Severity: bugfix` or `security`.
3. Merge the fix forward into `main`.

Clients on the security policy receive it automatically in their next window.

**Manual / local equivalent**

```bash
uv run --directory apps/api python ../../release/release.py build  --version X --registry R --push
uv run --directory apps/api python ../../release/release.py sign   --version X --key <vault>/vexora-release.key.pem
uv run --directory apps/api python ../../release/release.py feed   --version X --channel stable --key <vault>/vexora-release.key.pem
uv run --directory apps/api python ../../release/release.py refresh --channel stable --key <vault>/vexora-release.key.pem   # before the feed expires
uv run --directory apps/api python ../../release/release.py bundle --version X
```

**Release key**
- Created once with `release.py keygen`.
- The private key lives offline or in the CI secret store and is **never** in git.
- The public key is committed to `release_keys/`.
- **Rotation:** ship a release that trusts both keys, then switch signing.

## 5. Fixing bugs without access: the support bundle

**What the client sends:** the administrator downloads **System & Updates → Download support bundle** and sends it to Clarus-IT support.

**What it contains**
- Versions and the schema revision.
- Settings shapes.
- Updater and update history.
- Audit-chain status and worker heartbeats.
- Every connector's health and last error.
- Failed syncs (3 days), agent-step outcomes and AI-call outcomes.

Connector and sync **error texts are scrubbed** before they are written: URL paths and query
strings, JSON / quoted response bodies, e-mail addresses and long token-like strings are
removed and each error is cut to 240 characters, so a vendor response quoted in an error
cannot carry a token into the bundle.

**What it never contains**
- Secrets, alert contents or evidence.
- Values that look like secrets. These are redacted again before zipping, and the administrator can read the JSON before sending it.

**Workflow**
1. Reproduce the issue from the bundle.
2. Write a failing test, fix it, and release a PATCH.
3. The client receives it through the channel.

## 6. Rules that keep updates safe (for developers)

- **Migrations are expand/contract.** A release may only *add* (columns nullable or with defaults, new tables, new indexes). Removing or renaming happens in a later release, once no running version uses the old shape. This is what makes rollback to the previous image safe after a migration.
- **Never edit a migration that has shipped.** Write a new revision.
- **Data migrations must be idempotent**, so they can run again after an interrupted update.
- **Every bug fix ships with a test that fails without it.**
- **Configuration has defaults.** New settings must not be required at upgrade. New sections of `system_settings` are read with defaults, and unknown keys are ignored.
- **Bundled content** (Sigma library, analytics, playbooks, community skills) is versioned and re-synced by the migrate step (`vexora import-sigma-library`). Client choices, such as enabled rules and playbooks, are preserved.

## Validation status (this delivery)

**Tested**
- API: signature binding, tamper and unknown-key refusal, upgrade path, feed check, install request, one install at a time, offline bundle accept/reject, the automatic policy, and support-bundle redaction (backend tests).
- Updater state machine against a scripted Docker: success, untrusted release, version and upgrade-path refusal, image-ID mismatch, failed migration, unhealthy-version rollback, backup restore (8 tests).

**Run on the lab**
- `release.py` built 1.0.0 and 1.0.1 images.
- The lab runs the signed 1.0.0 images.
- The updater container is running (heartbeat, trusted key, Docker Compose available).
- The platform verified the signed 1.0.1 feed and offers it.

**Not yet run**
- The actual install of 1.0.1 on the lab (the UI-driven switch) was not executed in this session; the action needs the operator's approval.
- The CI workflows have not run yet: the project is not yet in a git repository.
