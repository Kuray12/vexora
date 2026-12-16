"""VEXORA updater agent: installs signed releases inside the client environment.

It runs next to the platform (docker compose service ``updater``, opt-in profile) and is
the only component with Docker access. It acts only on install requests written by the
API into the shared updates directory, and only for releases signed by a trusted key.

Install procedure (every step is recorded in status/<job>.json, shown in the UI):

1. verify       signature, product, version newer than the running one, upgrade path
2. images       pull by reference (online) or ``docker load`` (offline bundle); the image
                IDs must equal the signed ones
3. backup       ``pg_dump`` of the database into updates/backups (last 5 kept)
4. migrate      schema migrations with the NEW image (old containers keep running)
5. switch       recreate api, worker, web on the new images
6. health       the new API must report healthy on the new image within the time limit
-> failure after 4: roll back to the previous images; if the previous version is not
   healthy either, restore the backup taken in step 3.

Git mode (installations cloned from a Git repository, e.g. a private GitHub repo): the
updater fetches the configured branch, reports the pending commits to the UI, and on request
fast-forwards the checkout, builds the images, backs up the database, migrates, switches and
health-checks, with the same rollback (previous commit, previous images, database restore).

Usage:  python updater.py run          (service loop)
        python updater.py apply FILE   (one job file, e.g. from a host shell / cron)
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import posixpath
import re
import shutil
import subprocess
import sys
import tarfile
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

UPDATER_VERSION = "1.1.0"
UPDATES = Path(os.environ.get("UPDATES_DIR", "/updates"))
PROJECT = Path(os.environ.get("PROJECT_DIR", "/project"))
KEYS_DIR = Path(os.environ.get("KEYS_DIR", "/project/apps/api/vexora/core/system/release_keys"))
HEALTH_TIMEOUT = int(os.environ.get("HEALTH_TIMEOUT", "240"))
KEEP_BACKUPS = 5
MIN_FREE_GB = float(os.environ.get("MIN_FREE_GB", "5"))  # images + database backup
IMAGE_VARS = {
    "api": "VEXORA_API_IMAGE",
    "web": "VEXORA_WEB_IMAGE",
    "updater": "VEXORA_UPDATER_IMAGE",
}
GIT_SOURCE = os.environ.get("VEXORA_UPDATE_SOURCE", "auto")  # auto | git | release
GIT_BRANCH = os.environ.get("VEXORA_UPDATE_BRANCH", "main")
GIT_CHECK_EVERY = int(os.environ.get("VEXORA_GIT_CHECK_MINUTES", "30")) * 60
SSH_DIR = Path(os.environ.get("GIT_SSH_DIR", "/host-ssh"))
SSH_KEY = os.environ.get("VEXORA_GIT_SSH_KEY", "vexora_deploy")
# Opt-in: an ssh-keygen "allowed signers" file (e.g. /host-ssh/allowed_signers). When set,
# every commit an update would fast-forward over must carry a valid SSH signature by one of
# those keys (git verify-commit), and only then may auto_install='all' apply it unattended.
GIT_ALLOWED_SIGNERS = os.environ.get("VEXORA_GIT_ALLOWED_SIGNERS", "").strip()
MAX_VERIFY_COMMITS = 500
OPTIONAL_SERVICES = ("syslog", "sandbox")  # recreated too when they run (they use the api image)
SHA = re.compile(r"^[0-9a-f]{40}$")
SEMVER = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$")
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
# configured update channel (carried in the job) -> signed manifest channels it may install
CHANNEL_ACCEPTS = {"stable": {"stable"}, "beta": {"stable", "beta"}}

Runner = Callable[[list[str]], tuple[int, str]]


class UpdateFailed(Exception):
    pass


def now() -> str:
    return datetime.now(UTC).isoformat()


# --------------------------------------------------------------------------- shell


def shell(cmd: list[str], stdout_path: Path | None = None) -> tuple[int, str]:
    if stdout_path is not None:
        with stdout_path.open("wb") as out:
            # fixed argv lists; the only variable parts are signed image refs
            p = subprocess.run(  # noqa: S603
                cmd, stdout=out, stderr=subprocess.PIPE, timeout=3600, check=False
            )
        return p.returncode, p.stderr.decode(errors="replace")[-4000:]
    p = subprocess.run(cmd, capture_output=True, timeout=3600, check=False)  # noqa: S603
    return p.returncode, (p.stdout + p.stderr).decode(errors="replace")[-4000:]


def shell_stdout(cmd: list[str]) -> tuple[int, str]:
    """Like shell(), but returns the complete stdout only (for JSON output)."""
    p = subprocess.run(cmd, capture_output=True, timeout=600, check=False)  # noqa: S603
    return p.returncode, p.stdout.decode(errors="replace")


def compose(*args: str) -> list[str]:
    return [
        "docker",
        "compose",
        "--project-directory",
        str(PROJECT),
        "-f",
        str(PROJECT / "docker-compose.yml"),
        *args,
    ]


# --------------------------------------------------------------------------- release checks


def parse(v: str) -> tuple[Any, ...]:
    """Sort key for a semantic version; a release sorts after its own pre-releases.

    Pre-release identifiers compare numerically when numeric, else as text, numeric first
    (semver 11). Unparseable versions sort lowest.
    """
    m = SEMVER.match((v or "").strip().removesuffix("-dev"))
    if not m:
        return (0, 0, 0, 0, ())
    pre = m.group(4)
    ids = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in (pre or "").split(".") if p)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)), 0 if pre else 1, ids)


def trusted_keys() -> dict[str, Ed25519PublicKey]:
    files = sorted(KEYS_DIR.glob("*.pub")) if KEYS_DIR.is_dir() else []
    raw = [f.read_text().strip() for f in files]
    extra = os.environ.get("VEXORA_UPDATE_TRUSTED_KEYS", "")
    raw += [k.strip() for k in extra.split(",") if k.strip()]
    out = {}
    for k in raw:
        try:
            out[hashlib.sha256(base64.b64decode(k)).hexdigest()[:16]] = (
                Ed25519PublicKey.from_public_bytes(base64.b64decode(k))
            )
        except (ValueError, TypeError):
            continue
    return out


def verify(
    signed: dict[str, Any], keys: dict[str, Ed25519PublicKey], channel: str | None = "stable"
) -> dict[str, Any]:
    """Independent re-verification (the updater does not trust the API's check).

    ``channel`` is the installation's update channel from the job (a job without one is
    treated as stable, the strictest); the *signed* manifest channel must be accepted on it.
    """
    m, sig, kid = signed.get("manifest"), signed.get("signature"), signed.get("key_id")
    if not isinstance(m, dict) or kid not in keys:
        raise UpdateFailed("release is not signed by a trusted key")
    body = json.dumps(m, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    try:
        keys[kid].verify(base64.b64decode(sig or ""), body)
    except (InvalidSignature, ValueError) as exc:
        raise UpdateFailed("release signature is invalid") from exc
    if m.get("product") != "vexora" or not SEMVER.match(str(m.get("version"))):
        raise UpdateFailed("not a VEXORA release")
    rel_channel = m.get("channel", "stable")
    if rel_channel not in CHANNEL_ACCEPTS.get(channel or "stable", set()):
        raise UpdateFailed(
            f"release is signed for the {rel_channel} channel, not for this "
            f"installation's {channel or 'stable'} channel"
        )
    for name in ("api", "web"):
        img = (m.get("images") or {}).get(name) or {}
        if not re.match(r"^sha256:[0-9a-f]{64}$", str(img.get("id"))) or not img.get("ref"):
            raise UpdateFailed(f"release has no pinned {name} image")
    return m


# --------------------------------------------------------------------------- .env


def read_env(path: Path) -> list[str]:
    return path.read_text(encoding="utf-8").splitlines() if path.exists() else []


def set_env(lines: list[str], values: dict[str, str]) -> list[str]:
    out, seen = [], set()
    for line in lines:
        key = line.split("=", 1)[0].strip()
        if key in values and not line.lstrip().startswith("#"):
            out.append(f"{key}={values[key]}")
            seen.add(key)
        else:
            out.append(line)
    out += [f"{k}={v}" for k, v in values.items() if k not in seen]
    return out


def env_value(lines: list[str], key: str) -> str | None:
    for line in lines:
        if line.split("=", 1)[0].strip() == key:
            return line.split("=", 1)[1].strip()
    return None


# --------------------------------------------------------------------------- job


# Keys docker / containerd read from the archive metadata. Go's encoding/json matches keys
# case-insensitively and keeps the last duplicate, Python is exact and also keeps the last:
# any key that differs from these only by case, or any duplicate key, is refused so that
# both parsers necessarily see the same document.
DOCKER_KEYS = frozenset({"Config", "RepoTags", "Layers", "LayerSources", "Parent"})
OCI_KEYS = frozenset(
    {
        "schemaVersion",
        "mediaType",
        "manifests",
        "config",
        "layers",
        "digest",
        "size",
        "annotations",
        "platform",
        "subject",
        "artifactType",
        "urls",
        "data",
    }
)
NAME_ANNOTATION = "io.containerd.image.name"
REF_ANNOTATION = "org.opencontainers.image.ref.name"


def normalize_ref(ref: str) -> str:
    """Fully qualified image reference (docker.io/library/x:latest style) for comparisons."""
    ref = ref.strip()
    first, _, rest = ref.partition("/")
    if not rest or ("." not in first and ":" not in first and first != "localhost"):
        ref = "docker.io/" + ref
        first, _, rest = ref.partition("/")
    if first == "docker.io" and "/" not in rest:
        ref = f"docker.io/library/{rest}"
    last = ref.rsplit("/", 1)[1]
    return ref if (":" in last or "@" in last) else ref + ":latest"


def strict_json(data: bytes, canonical: frozenset[str] = frozenset()) -> Any:
    lowered = {k.lower(): k for k in canonical}

    def hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        seen: set[str] = set()
        for k, v in pairs:
            if k.lower() in seen:
                raise UpdateFailed(f"bundle metadata repeats the key {k[:40]!r}")
            if k.lower() in lowered and lowered[k.lower()] != k:
                raise UpdateFailed(f"bundle metadata has a non-canonical key {k[:40]!r}")
            seen.add(k.lower())
            out[k] = v
        return out

    try:
        return json.loads(data, object_pairs_hook=hook)
    except ValueError as exc:
        raise UpdateFailed("bundle metadata is not valid JSON") from exc


def verify_bundle(images_tar: Path, signed: dict[str, str]) -> dict[str, set[str]]:
    """Check a ``docker save`` archive against the signed images, before ``docker load``.

    ``signed`` maps each signed image ref to its signed config digest. The archive must hold
    exactly those images, each under exactly one (signed) tag, in manifest.json and, when
    present, in index.json / repositories; every config and manifest blob is hashed here.

    Returns {ref: image IDs the daemon may report for it after the load}: the signed config
    digest (classic image store) plus the bundle's manifest/index digests that were verified
    to resolve to that config (containerd image store).
    """
    want = {normalize_ref(r): r for r in signed}
    accept: dict[str, set[str]] = {r: {d} for r, d in signed.items()}

    def signed_ref(name: Any) -> str:
        key = normalize_ref(name) if isinstance(name, str) and name.strip() else ""
        if key not in want:
            raise UpdateFailed(
                f"bundle contains an image that is not part of the signed release "
                f"({str(name)[:100]})"
            )
        return want[key]

    with tarfile.open(images_tar, "r:") as tar:  # `docker save` output is never compressed
        files: dict[str, tarfile.TarInfo] = {}
        for member in tar.getmembers():
            name = posixpath.normpath(member.name)
            if name.startswith(("/", "../")) or name == "..":
                raise UpdateFailed(f"bundle has an unsafe path {member.name[:100]!r}")
            if member.isdir():
                continue
            if name in files:  # docker extracts the archive: the later copy would win
                raise UpdateFailed(f"bundle contains {name[:100]!r} twice")
            files[name] = member

        def read(path: str) -> bytes:
            member = files.get(posixpath.normpath(path or "-"))
            f = tar.extractfile(member) if member is not None and member.isfile() else None
            if f is None:
                raise UpdateFailed(f"bundle is missing {path[:100]!r}")
            return f.read()

        def blob(digest: Any) -> bytes | None:
            if not isinstance(digest, str) or not DIGEST.match(digest):
                raise UpdateFailed("bundle index has an invalid digest")
            path = "blobs/sha256/" + digest.split(":", 1)[1]
            if path not in files:
                return None
            data = read(path)
            if "sha256:" + hashlib.sha256(data).hexdigest() != digest:
                raise UpdateFailed(f"bundle blob {digest[:19]} does not match its digest")
            return data

        def configs(digest: str, depth: int = 0) -> set[str]:
            """Config digests a manifest / index resolves to (missing platforms skipped)."""
            data = blob(digest)
            if data is None or depth > 2:
                raise UpdateFailed(f"bundle is missing the manifest {digest[:19]}")
            doc = strict_json(data, OCI_KEYS)
            if not isinstance(doc, dict):
                raise UpdateFailed("bundle manifest is not a JSON object")
            if isinstance(doc.get("config"), dict):
                cfg = doc["config"].get("digest")
                if blob(cfg) is None:
                    raise UpdateFailed(f"bundle is missing the config {str(cfg)[:19]}")
                return {cfg}
            found: set[str] = set()
            for d in doc.get("manifests") or []:
                if not isinstance(d, dict):
                    raise UpdateFailed("bundle index entry is not a JSON object")
                if (d.get("platform") or {}).get("os") == "unknown":
                    continue  # build attestation, never run
                if blob(d.get("digest")) is not None:
                    found |= configs(d["digest"], depth + 1)
            return found

        entries = strict_json(read("manifest.json"), DOCKER_KEYS)
        if not isinstance(entries, list) or not entries or len(entries) > len(signed):
            raise UpdateFailed("bundle manifest.json must list exactly the signed images")
        seen: set[str] = set()
        for e in entries:
            tags = e.get("RepoTags") if isinstance(e, dict) else None
            if not isinstance(tags, list) or len(tags) != 1:
                raise UpdateFailed("each image in the bundle must carry exactly one tag")
            ref = signed_ref(tags[0])
            if ref in seen:
                raise UpdateFailed(f"bundle lists {ref} twice")
            seen.add(ref)
            config = read(str(e.get("Config") or ""))
            if "sha256:" + hashlib.sha256(config).hexdigest() != signed[ref]:
                raise UpdateFailed(f"{ref} in the bundle does not match the signature")
        if seen != set(signed):
            missing = ", ".join(sorted(set(signed) - seen))
            raise UpdateFailed(f"bundle does not contain the signed image(s) {missing}")

        if "repositories" in files:  # legacy metadata: may only name signed tags
            repos = strict_json(read("repositories"))
            if not isinstance(repos, dict):
                raise UpdateFailed("bundle repositories file is not a JSON object")
            for repo, tags in repos.items():
                for tag in tags if isinstance(tags, dict) else {"": None}:
                    signed_ref(f"{repo}:{tag}")

        if "index.json" in files:  # OCI layout, used by the containerd image store
            index = strict_json(read("index.json"), OCI_KEYS)
            descriptors = index.get("manifests") if isinstance(index, dict) else None
            if not isinstance(descriptors, list):
                raise UpdateFailed("bundle index.json has no manifests")
            for d in descriptors:
                ann = (d.get("annotations") if isinstance(d, dict) else None) or {}
                name, short = ann.get(NAME_ANNOTATION), ann.get(REF_ANNOTATION)
                if not isinstance(name, str) and isinstance(short, str) and "/" in short:
                    name = short
                if not isinstance(name, str):
                    raise UpdateFailed("bundle index.json has an image without a name")
                ref = signed_ref(name)
                if isinstance(short, str) and short != normalize_ref(ref).rsplit(":", 1)[1]:
                    if "/" not in short or signed_ref(short) != ref:
                        raise UpdateFailed(f"bundle index.json names {ref} inconsistently")
                if configs(d.get("digest")) != {signed[ref]}:
                    raise UpdateFailed(f"{ref} in the bundle index does not match the signature")
                accept[ref].add(d["digest"])
    return accept


def loaded_refs(output: str) -> tuple[list[str], list[str]]:
    """(``Loaded image:`` refs, ``Loaded image ID:`` IDs) from ``docker load`` output."""
    refs, ids = [], []
    for line in output.splitlines():
        line = line.strip()
        if line.startswith("Loaded image ID:"):
            ids.append(line.split(":", 1)[1].strip())
        elif line.startswith("Loaded image:"):
            refs.append(line.split(":", 1)[1].strip())
    return refs, ids


class Job:
    def __init__(self, job: dict[str, Any], run: Runner = shell) -> None:
        self.job, self.run = job, run
        self.id = job["id"]
        self.status_path = UPDATES / "status" / f"{self.id}.json"
        self.state: dict[str, Any] = {
            "id": self.id,
            "version": job.get("version"),
            "state": "running",
            "started_at": now(),
            "steps": [],
        }

    def step(self, name: str, ok: bool, detail: str = "") -> None:
        self.state["steps"].append({"at": now(), "step": name, "ok": ok, "detail": detail[-1500:]})
        self.save()

    def save(self) -> None:
        self.status_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.status_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.state, indent=2), encoding="utf-8")
        tmp.replace(self.status_path)

    def must(self, name: str, cmd: list[str]) -> str:
        rc, out = self.run(cmd)
        self.step(name, rc == 0, out)
        if rc != 0:
            raise UpdateFailed(f"{name} failed")
        return out

    # ----------------------------------------------------------------- helpers
    def image_id(self, ref: str) -> str | None:
        rc, out = self.run(["docker", "image", "inspect", "--format", "{{.Id}}", ref])
        return out.strip() if rc == 0 else None

    def config_digests(self, ref: str, depth: int = 0) -> set[str]:
        """Config digests behind a registry reference (manifest, or index -> platform manifests).

        The registry content is addressed by digest, so this ties a pulled image to the signed
        configuration digest on every Docker image store (classic store: the image ID is that
        config digest; containerd store: the image ID is the manifest digest).
        """
        cmd = ["docker", "buildx", "imagetools", "inspect", "--raw", ref]
        rc, out = shell_stdout(cmd) if self.run is shell else self.run(cmd)
        if rc != 0 or depth > 2:
            return set()
        try:
            doc = json.loads(out)
        except ValueError:
            return set()
        if isinstance(doc.get("config"), dict) and doc["config"].get("digest"):
            return {doc["config"]["digest"]}
        repo = ref.split("@", 1)[0]
        found: set[str] = set()
        for m in doc.get("manifests") or []:
            plat = m.get("platform") or {}
            if plat.get("os") == "unknown" or not m.get("digest"):
                continue  # build attestations
            found |= self.config_digests(f"{repo}@{m['digest']}", depth + 1)
        return found

    def repo_digests(self, ref: str) -> list[str]:
        cmd = ["docker", "image", "inspect", "--format", "{{json .RepoDigests}}", ref]
        rc, out = shell_stdout(cmd) if self.run is shell else self.run(cmd)
        try:
            entries = json.loads(out) if rc == 0 else []
        except ValueError:
            entries = []
        repo = ref.rsplit(":", 1)[0] if ref.rfind(":") > ref.rfind("/") else ref
        return [
            e.split("@", 1)[1]
            for e in entries or []
            if "@" in e and (e.split("@", 1)[0] == repo or repo.endswith("/" + e.split("@", 1)[0]))
        ]

    def matches(self, ref: str, signed: str, offline: dict[str, set[str]]) -> bool:
        """True when the local image for ``ref`` is the one whose config digest was signed."""
        local = self.image_id(ref)
        if local is None:
            return False
        if local == signed:
            return True
        if offline:
            # the daemon's post-load image ID must be a digest hashed from the bundle and
            # verified to resolve to the signed config (never the pre-load parse alone)
            return local in offline.get(ref, set())
        repo = ref.rsplit(":", 1)[0] if ref.rfind(":") > ref.rfind("/") else ref
        return any(signed in self.config_digests(f"{repo}@{d}") for d in self.repo_digests(ref))

    def api_container(self) -> str:
        rc, out = self.run(compose("ps", "-q", "api"))
        return out.strip().splitlines()[0] if rc == 0 and out.strip() else ""

    def healthy_on(self, image_id: str | None) -> bool:
        deadline = time.monotonic() + HEALTH_TIMEOUT
        while time.monotonic() < deadline:
            cid = self.api_container()
            if cid:
                rc, out = self.run(
                    ["docker", "inspect", "--format", "{{.Image}} {{.State.Health.Status}}", cid]
                )
                parts = out.split()
                if (
                    rc == 0
                    and len(parts) == 2
                    and parts[1] == "healthy"
                    and (image_id is None or parts[0] == image_id)
                ):
                    return True
            time.sleep(5)
        return False

    def preflight(self) -> None:
        """Checks before anything is touched; a failure leaves the platform exactly as it was."""
        free = shutil.disk_usage(UPDATES).free / 1024**3
        if free < MIN_FREE_GB:
            raise UpdateFailed(
                f"only {free:.1f} GB free for images and the backup (need {MIN_FREE_GB:.0f} GB)"
            )
        rc, out = self.run(compose("exec", "-T", "postgres", "pg_isready"))
        if rc != 0:
            raise UpdateFailed(f"database is not ready: {out[-200:]}")
        if not self.healthy_on(None):
            raise UpdateFailed("the running version is not healthy; fix it before updating")
        self.step("preflight", True, f"{free:.0f} GB free, database ready, current version healthy")

    # ----------------------------------------------------------------- procedure
    def apply(self) -> dict[str, Any]:
        env_path = PROJECT / ".env"
        backup_env = PROJECT / f".env.before-{self.id}"
        before = read_env(env_path)
        dump: Path | None = None
        migrated = False
        try:
            m = verify(self.job["release"], trusted_keys(), self.job.get("channel"))
            current = self.current_version(before)
            if parse(m["version"]) <= parse(current):
                raise UpdateFailed(f"{m['version']} is not newer than {current}")
            if parse(m.get("min_upgrade_from", "0.0.0")) > parse(current):
                raise UpdateFailed(f"{m['version']} needs {m['min_upgrade_from']} first")
            self.step("verify", True, f"signed release {m['version']} (from {current})")
            self.preflight()

            images = m["images"]
            offline: dict[str, set[str]] = {}
            if self.job.get("source") == "offline":
                bundle = UPDATES / "bundles" / Path(str(self.job.get("bundle"))).name
                cmd, offline = self._load_bundle(bundle, images)
                self._check_loaded(self.must("load images", cmd), offline)
            local_ids: dict[str, str] = {}
            for name, img in images.items():
                if not self.matches(img["ref"], img["id"], offline):
                    if offline:
                        raise UpdateFailed(f"{name} image was not loaded from the bundle")
                    self.must(f"pull {name}", ["docker", "pull", img["ref"]])
                if not self.matches(img["ref"], img["id"], offline):
                    raise UpdateFailed(
                        f"{name} image does not match the signed release "
                        f"({self.image_id(img['ref'])} is not config {img['id']})"
                    )
                local_ids[name] = self.image_id(img["ref"]) or img["id"]
            self.step("images", True, "all images match the signed configuration digests")

            dump = self._backup(current)
            values = {IMAGE_VARS[n]: i["ref"] for n, i in images.items() if n in IMAGE_VARS}
            values["VEXORA_VERSION"] = m["version"]
            backup_env.write_text("\n".join(before) + "\n", encoding="utf-8")
            env_path.write_text("\n".join(set_env(before, values)) + "\n", encoding="utf-8")

            self.must("migrate", compose("run", "--rm", "--no-deps", "migrate"))
            migrated = True
            self.must(
                "switch", compose("up", "-d", "--no-deps", "--no-build", "api", "worker", "web")
            )
            if not self.healthy_on(local_ids["api"]):
                raise UpdateFailed("the new version did not become healthy")
            self.step("health", True, "API healthy on the new image")
            self.state |= {"state": "succeeded", "finished_at": now()}
            self.save()
            backup_env.unlink(missing_ok=True)
            if "updater" in images and images["updater"]["id"] != os.environ.get("SELF_IMAGE_ID"):
                self.run(compose("up", "-d", "--no-deps", "--no-build", "updater"))  # last
            return self.state
        except Exception as exc:
            self.step("error", False, str(exc))
            self._rollback(before, env_path, dump, migrated)
            self.state |= {"state": "failed", "finished_at": now(), "error": str(exc)}
            self.save()
            return self.state
        finally:
            self._cleanup_bundle()

    def current_version(self, env: list[str]) -> str:
        """The newest of every version the installation reports: .env VEXORA_VERSION, the
        version the running API image reports, and the job's from_version. Taking the newest
        only makes the downgrade / upgrade-path checks stricter. Refuses when none is known
        (never assumes 0.0.0, which would let any signed release be installed over it)."""
        found = [
            v.strip().removesuffix("-dev")
            for v in (
                env_value(env, "VEXORA_VERSION"),
                self.running_version(),
                str(self.job.get("from_version") or ""),
            )
            if v
        ]
        known = [v for v in found if SEMVER.match(v)]
        if not known:
            raise UpdateFailed(
                "the running version is unknown (no VEXORA_VERSION in .env and the API did "
                "not report one); refusing to update"
            )
        return max(known, key=parse)

    def running_version(self) -> str | None:
        """vexora.__version__ inside the running API container (None when unavailable)."""
        rc, out = self.run(
            compose("exec", "-T", "api", "python", "-c", "import vexora; print(vexora.__version__)")
        )
        lines = out.strip().splitlines() if rc == 0 else []
        v = lines[-1].strip().removesuffix("-dev") if lines else ""
        return v if SEMVER.match(v) else None

    def _cleanup_bundle(self) -> None:
        """An offline bundle (up to 8 GB) and its extracted images.tar are deleted after the
        job, success or failure: the images are in the Docker store by then, and a failed
        bundle has to be uploaded again anyway."""
        if self.job.get("source") != "offline" or not self.job.get("bundle"):
            return
        bundle = UPDATES / "bundles" / Path(str(self.job["bundle"])).name
        for f in (bundle, bundle.with_name(f"{bundle.stem}-images.tar")):
            try:
                f.unlink(missing_ok=True)
            except OSError:
                pass

    def _check_loaded(self, output: str, offline: dict[str, set[str]]) -> None:
        """What the daemon reports loading must be signed refs / verified digests only."""
        want = {normalize_ref(r) for r in offline}
        ids = set().union(*offline.values()) if offline else set()
        refs, loaded_ids = loaded_refs(output)
        extra = [r for r in refs if normalize_ref(r) not in want]
        for ref in extra:  # never leave an unsigned tag behind for a later `compose up`
            self.run(["docker", "image", "rm", "--no-prune", ref])
        if extra:
            raise UpdateFailed(f"the bundle loaded unsigned image tags: {', '.join(extra)[:300]}")
        bad = [i for i in loaded_ids if i not in ids]
        if bad:
            raise UpdateFailed(f"the bundle loaded unsigned images: {', '.join(bad)[:300]}")

    def _load_bundle(
        self, bundle: Path, images: dict[str, dict[str, str]]
    ) -> tuple[list[str], dict[str, set[str]]]:
        """Extract images.tar and verify it against the signed images (before loading)."""
        target = UPDATES / "bundles" / f"{bundle.stem}-images.tar"
        with tarfile.open(bundle, "r:") as tar:  # uncompressed only: no decompression bomb
            member = tar.getmember("images.tar")
            with tar.extractfile(member) as src, target.open("wb") as dst:  # type: ignore[union-attr]
                while chunk := src.read(8 * 1024 * 1024):
                    dst.write(chunk)
        try:
            accept = verify_bundle(target, {i["ref"]: i["id"] for i in images.values()})
        except (UpdateFailed, tarfile.TarError, OSError) as exc:
            target.unlink(missing_ok=True)
            raise UpdateFailed(f"offline bundle rejected: {exc}") from exc
        return ["docker", "load", "-i", str(target)], accept

    def _backup(self, current: str) -> Path:
        d = UPDATES / "backups"
        d.mkdir(parents=True, exist_ok=True)
        path = d / f"vexora-{current}-{datetime.now(UTC):%Y%m%d-%H%M%S}.dump"
        cmd = compose(
            "exec", "-T", "postgres", "sh", "-c", 'pg_dump -U "$POSTGRES_USER" -Fc "$POSTGRES_DB"'
        )
        rc, err = shell(cmd, stdout_path=path) if self.run is shell else self.run(cmd)
        if rc != 0 or (self.run is shell and path.stat().st_size < 1024):
            raise UpdateFailed(f"database backup failed: {err[-300:]}")
        self.step("backup", True, path.name)
        for old in sorted(d.glob("vexora-*.dump"))[:-KEEP_BACKUPS]:
            old.unlink(missing_ok=True)
        return path

    def _rollback(
        self, before: list[str], env_path: Path, dump: Path | None, migrated: bool
    ) -> None:
        if not before:
            return
        env_path.write_text("\n".join(before) + "\n", encoding="utf-8")
        if not migrated:
            self.step("rollback", True, "nothing switched; previous version untouched")
            return
        rc, out = self.run(compose("up", "-d", "--no-deps", "--no-build", "api", "worker", "web"))
        self.step("rollback", rc == 0, "previous images restored " + out[-300:])
        if self.healthy_on(None):
            self.step("rollback health", True, "previous version healthy")
            return
        if dump is None:
            self.step("restore", False, "previous version unhealthy and no backup available")
            return
        cmd = compose(
            "exec",
            "-T",
            "postgres",
            "sh",
            "-c",
            'pg_restore --clean --if-exists -U "$POSTGRES_USER" -d "$POSTGRES_DB"',
        )
        if self.run is shell:
            with dump.open("rb") as f:
                p = subprocess.run(  # noqa: S603
                    cmd, stdin=f, capture_output=True, timeout=3600, check=False
                )
            rc, out = p.returncode, (p.stdout + p.stderr).decode(errors="replace")[-1000:]
        else:
            rc, out = self.run([*cmd, f"< {dump.name}"])
        self.step("restore database", rc == 0, f"from {dump.name} " + out)
        self.run(compose("up", "-d", "--no-deps", "--no-build", "api", "worker", "web"))
        self.step("restore health", self.healthy_on(None), "after database restore")


# --------------------------------------------------------------------------- git mode


def git_mode() -> bool:
    if GIT_SOURCE in ("git", "release"):
        return GIT_SOURCE == "git"
    return (PROJECT / ".git").exists()


def _owner() -> tuple[int, int]:
    st = PROJECT.stat()
    return st.st_uid, st.st_gid


def _is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


def ensure_git_user() -> None:
    """Git runs as the owner of the checkout, so files never become root-owned on the host.

    ssh needs a passwd entry for that uid; add one inside the container when missing.
    """
    uid, gid = _owner()
    if not _is_root() or uid == 0:
        return
    import pwd  # POSIX only

    try:
        pwd.getpwuid(uid)
    except KeyError:
        with open("/etc/passwd", "a", encoding="utf-8") as f:
            f.write(f"vexora-git:x:{uid}:{gid}::/tmp:/sbin/nologin\n")


def sanitize(text: str) -> str:
    """Never show credentials embedded in a remote URL (https://user:token@host/...)."""
    return re.sub(r"(\w+://)[^/@\s]+@", r"\1", text)


def git_env() -> dict[str, str]:
    # git and ssh only read from HOME here (keys and known_hosts are passed explicitly)
    env = {**os.environ, "HOME": "/tmp", "GIT_TERMINAL_PROMPT": "0"}  # noqa: S108
    key = SSH_DIR / SSH_KEY
    if key.is_file():
        env["GIT_SSH_COMMAND"] = (
            f"ssh -i {key} -o IdentitiesOnly=yes -o BatchMode=yes "
            f"-o UserKnownHostsFile={SSH_DIR / 'known_hosts'} -o StrictHostKeyChecking=yes"
        )
    return env


def git(*args: str, timeout: int = 300) -> tuple[int, str]:
    uid, gid = _owner()
    kw: dict[str, Any] = {}
    if _is_root() and uid != 0:
        kw = {"user": uid, "group": gid, "extra_groups": []}
    cmd = ["git", "-c", f"safe.directory={PROJECT}", "-C", str(PROJECT), *args]
    try:
        p = subprocess.run(  # noqa: S603
            cmd, capture_output=True, timeout=timeout, check=False, env=git_env(), **kw
        )
    except subprocess.TimeoutExpired:
        return 124, f"git {args[0]} timed out"
    return p.returncode, sanitize((p.stdout + p.stderr).decode(errors="replace"))[-3000:]


def _rev(ref: str) -> str:
    rc, out = git("rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}")
    if rc != 0:
        raise UpdateFailed(f"unknown revision {ref}")
    return out.strip()


def _version_at(ref: str) -> str | None:
    rc, out = git("show", f"{ref}:VERSION")
    return out.strip() if rc == 0 else None


def _commit(ref: str) -> dict[str, Any]:
    _, out = git("log", "-1", "--format=%H%x1f%s%x1f%an%x1f%cI", ref)
    sha, subject, author, date = [*out.strip().split("\x1f"), "", "", "", ""][:4]
    return {
        "sha": sha,
        "subject": subject,
        "author": author,
        "date": date,
        "version": _version_at(ref),
    }


def verify_signatures(base: str, target: str) -> str:
    """Check the signature of every commit in base..target against the allowed signers.

    Returns "not_configured" when no allowed-signers file is configured (opt-in), or
    "verified"; raises UpdateFailed when the file is configured but missing, or any commit
    is unsigned / signed by a key that is not allowed.
    """
    if not GIT_ALLOWED_SIGNERS:
        return "not_configured"
    signers = Path(GIT_ALLOWED_SIGNERS)
    if not signers.is_file():
        raise UpdateFailed(f"allowed signers file {GIT_ALLOWED_SIGNERS} not found")
    rc, out = git("rev-list", f"--max-count={MAX_VERIFY_COMMITS + 1}", f"{base}..{target}")
    shas = out.split() if rc == 0 else []
    if rc != 0 or len(shas) > MAX_VERIFY_COMMITS:
        raise UpdateFailed("cannot list the commits to verify")
    for sha in shas:
        if not SHA.match(sha):
            raise UpdateFailed("cannot list the commits to verify")
        rc, _ = git("-c", f"gpg.ssh.allowedSignersFile={signers}", "verify-commit", sha)
        if rc != 0:
            raise UpdateFailed(f"commit {sha[:10]} is not signed by an allowed signer")
    return "verified"


def dirty_files() -> list[str]:
    # --no-optional-locks: a status check never takes index.lock (no clash with host git)
    rc, out = git("--no-optional-locks", "status", "--porcelain", "--untracked-files=no")
    return (
        [ln[3:] for ln in out.splitlines() if ln.strip()][:20]
        if rc == 0
        else ["(git status failed)"]
    )


def git_check(fetch: bool = True) -> dict[str, Any]:
    """Fetch the branch and describe what an update would install; saved to git.json."""
    out: dict[str, Any] = {"mode": "git", "branch": GIT_BRANCH, "checked_at": now()}
    try:
        rc, url = git("remote", "get-url", "origin")
        out["remote"] = sanitize(url.strip()) if rc == 0 else None
        if fetch:
            rc, msg = git("fetch", "--quiet", "origin", GIT_BRANCH, timeout=180)
            if rc != 0:
                raise UpdateFailed(f"git fetch failed: {msg.strip()[-400:]}")
        upstream = f"origin/{GIT_BRANCH}"
        out["head"] = _commit("HEAD")
        out["remote_head"] = _commit(upstream)
        _, behind = git("rev-list", "--count", f"HEAD..{upstream}")
        _, ahead = git("rev-list", "--count", f"{upstream}..HEAD")
        out["behind"], out["ahead"] = int(behind.strip() or 0), int(ahead.strip() or 0)
        _, log = git("log", "-n", "50", "--format=%H%x1f%s%x1f%an%x1f%cI", f"HEAD..{upstream}")
        out["commits"] = [
            dict(zip(("sha", "subject", "author", "date"), ln.split("\x1f"), strict=False))
            for ln in log.splitlines()
            if ln.strip()
        ]
        out["dirty"] = dirty_files()
        try:  # shown in the UI; auto_install='all' applies only "verified" updates
            out["signatures"] = (
                verify_signatures("HEAD", upstream) if out["behind"] else "not_configured"
            )
            if not out["behind"] and GIT_ALLOWED_SIGNERS:
                out["signatures"] = "verified"  # nothing pending
        except UpdateFailed as exc:
            out["signatures"] = "unverified"
            out["signature_error"] = sanitize(str(exc))
    except (UpdateFailed, ValueError, OSError) as exc:
        out["error"] = sanitize(str(exc))
    UPDATES.mkdir(parents=True, exist_ok=True)
    tmp = UPDATES / ".git.json.tmp"
    tmp.write_text(json.dumps(out, indent=2), encoding="utf-8")
    tmp.replace(UPDATES / "git.json")
    return out


def image_tags() -> dict[str, str]:
    env = read_env(PROJECT / ".env")
    return {
        "api": env_value(env, "VEXORA_API_IMAGE") or "vexora-api:dev",
        "web": env_value(env, "VEXORA_WEB_IMAGE") or "vexora-web:dev",
    }


class GitJob(Job):
    """Install the fetched commit of the branch: fast-forward, build, migrate, switch."""

    def git_must(self, name: str, *args: str) -> str:
        rc, out = git(*args)
        self.step(name, rc == 0, out)
        if rc != 0:
            raise UpdateFailed(f"{name} failed")
        return out

    def running_optional(self) -> list[str]:
        rc, out = self.run(compose("ps", "--services", "--status", "running"))
        running = set(out.split()) if rc == 0 else set()
        return [s for s in OPTIONAL_SERVICES if s in running]

    def apply(self) -> dict[str, Any]:
        target = str(self.job.get("target") or "")
        prev: str | None = None
        old_images: dict[str, str] = {}
        services = ["api", "worker", "web"]
        dump: Path | None = None
        migrated = False
        try:
            if not SHA.match(target):
                raise UpdateFailed("invalid target commit")
            self.git_must("fetch", "fetch", "--quiet", "origin", GIT_BRANCH)
            if _rev(f"origin/{GIT_BRANCH}") != target:
                raise UpdateFailed(f"{GIT_BRANCH} moved since the check; check again")
            prev = _rev("HEAD")
            if prev == target:
                raise UpdateFailed("this commit is already installed")
            if git("merge-base", "--is-ancestor", prev, target)[0] != 0:
                raise UpdateFailed(
                    "not a fast-forward: the server checkout has commits that are not on "
                    f"origin/{GIT_BRANCH}"
                )
            if dirty := dirty_files():
                raise UpdateFailed("local changes to tracked files: " + ", ".join(dirty[:5]))
            _, n = git("rev-list", "--count", f"{prev}..{target}")
            self.step(
                "verify",
                True,
                f"{prev[:10]} -> {target[:10]}, {n.strip()} commit(s), "
                "fast-forward, clean checkout",
            )
            sig = verify_signatures(prev, target)
            self.step(
                "signatures",
                True,
                "every commit is signed by an allowed signer"
                if sig == "verified"
                else "signature verification not configured (VEXORA_GIT_ALLOWED_SIGNERS)",
            )
            self.preflight()
            services += self.running_optional()
            for tag in image_tags().values():
                if iid := self.image_id(tag):
                    old_images[tag] = iid
            self.git_must("checkout", "merge", "--ff-only", "--quiet", target)
            self.must("build", compose("build", "api", "web"))
            new_api = self.image_id(image_tags()["api"])
            dump = self._backup(str(self.job.get("from_version") or "current"))
            self.must("migrate", compose("run", "--rm", "--no-deps", "migrate"))
            migrated = True
            self.must("switch", compose("up", "-d", "--no-deps", "--no-build", *services))
            if not self.healthy_on(new_api):
                raise UpdateFailed("the new version did not become healthy")
            self.step("health", True, "API healthy on the new image")
            _, changed = git("diff", "--name-only", prev, target, "--", "apps/updater")
            if changed.strip():
                self.step(
                    "updater",
                    True,
                    "the updater itself changed; restart it from the host: "
                    "docker compose --profile updater up -d --build updater",
                )
            self.state |= {"state": "succeeded", "finished_at": now(), "commit": target}
            self.save()
            git_check(fetch=False)
            return self.state
        except Exception as exc:
            self.step("error", False, sanitize(str(exc)))
            self._git_rollback(prev, old_images, services, dump, migrated)
            self.state |= {"state": "failed", "finished_at": now(), "error": sanitize(str(exc))}
            self.save()
            git_check(fetch=False)
            return self.state

    def _git_rollback(
        self,
        prev: str | None,
        old_images: dict[str, str],
        services: list[str],
        dump: Path | None,
        migrated: bool,
    ) -> None:
        if prev is None:
            self.step("rollback", True, "nothing changed")
            return
        if _rev("HEAD") != prev:
            rc, out = git("reset", "--hard", "--quiet", prev)
            self.step("rollback code", rc == 0, f"back to {prev[:10]} {out}")
        for tag, iid in old_images.items():
            self.run(["docker", "tag", iid, tag])  # the previous build is still in the store
        if not migrated:
            self.step("rollback", True, "running containers were never switched")
            return
        rc, out = self.run(compose("up", "-d", "--no-deps", "--no-build", *services))
        self.step("rollback", rc == 0, "previous images restored " + out[-300:])
        if self.healthy_on(None):
            self.step("rollback health", True, "previous version healthy")
            return
        if dump is None:
            self.step("restore", False, "previous version unhealthy and no backup available")
            return
        self._restore(dump, services)

    def _restore(self, dump: Path, services: list[str]) -> None:
        cmd = compose(
            "exec",
            "-T",
            "postgres",
            "sh",
            "-c",
            'pg_restore --clean --if-exists -U "$POSTGRES_USER" -d "$POSTGRES_DB"',
        )
        if self.run is shell:
            with dump.open("rb") as f:
                p = subprocess.run(  # noqa: S603
                    cmd, stdin=f, capture_output=True, timeout=3600, check=False
                )
            rc, out = p.returncode, (p.stdout + p.stderr).decode(errors="replace")[-1000:]
        else:
            rc, out = self.run([*cmd, f"< {dump.name}"])
        self.step("restore database", rc == 0, f"from {dump.name} " + out)
        self.run(compose("up", "-d", "--no-deps", "--no-build", *services))
        self.step("restore health", self.healthy_on(None), "after database restore")


# --------------------------------------------------------------------------- service


def heartbeat() -> None:
    UPDATES.mkdir(parents=True, exist_ok=True)
    (UPDATES / "updater.json").write_text(
        json.dumps(
            {
                "version": UPDATER_VERSION,
                "at": now(),
                "keys": sorted(trusted_keys()),
                "mode": "git" if git_mode() else "release",
                "branch": GIT_BRANCH if git_mode() else None,
            }
        ),
        encoding="utf-8",
    )


def prepare_dirs() -> None:
    for sub in ("jobs", "status", "bundles", "backups"):
        (UPDATES / sub).mkdir(parents=True, exist_ok=True)
    uid = int(os.environ.get("APP_UID", "10001"))
    for p in (UPDATES, UPDATES / "jobs", UPDATES / "bundles"):
        try:
            os.chown(p, uid, uid)  # the API (uid 10001) writes jobs and bundles
        except (PermissionError, AttributeError):
            pass


def pending() -> list[dict[str, Any]]:
    out = []
    for f in sorted((UPDATES / "jobs").glob("*.json"), key=lambda p: p.stat().st_mtime):
        if (UPDATES / "status" / f.name).exists():
            continue
        try:
            out.append(json.loads(f.read_text(encoding="utf-8")))
        except (OSError, ValueError):
            continue
    return out


def writable_docker_config() -> None:
    """Building (git mode) needs a writable Docker config; the host's is mounted read-only.

    Copy its config.json (registry logins) into the container and point the CLI there.
    """
    src = Path(os.environ.get("DOCKER_CONFIG") or "")
    if not str(src) or not src.is_dir() or os.access(src, os.W_OK):
        return
    dst = Path("/root/.docker") if _is_root() else UPDATES / ".docker"
    dst.mkdir(parents=True, exist_ok=True)
    try:
        cfg = json.loads((src / "config.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        cfg = {}

    def usable(helper: str) -> bool:
        return shutil.which(f"docker-credential-{helper}") is not None

    # credential helpers of the host (e.g. Docker Desktop's) do not exist in this container
    if cfg.get("credsStore") and not usable(str(cfg["credsStore"])):
        cfg.pop("credsStore")
    cfg["credHelpers"] = {k: v for k, v in (cfg.get("credHelpers") or {}).items() if usable(v)}
    cfg.pop("currentContext", None)  # DOCKER_HOST points at the mounted socket
    (dst / "config.json").write_text(json.dumps(cfg), encoding="utf-8")
    os.environ["DOCKER_CONFIG"] = str(dst)


def job_for(job: dict[str, Any]) -> Job:
    return GitJob(job) if job.get("source") == "git" else Job(job)


def main() -> int:
    cmd = sys.argv[1] if len(sys.argv) > 1 else "run"
    if cmd == "apply":
        res = job_for(json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))).apply()
        print(json.dumps(res, indent=2))
        return 0 if res["state"] == "succeeded" else 1
    prepare_dirs()
    last_git = 0.0
    if git_mode():
        ensure_git_user()
        writable_docker_config()
    while True:
        heartbeat()
        if git_mode():
            request = UPDATES / "git-check.request"
            if request.exists() or time.monotonic() - last_git >= GIT_CHECK_EVERY:
                git_check()
                request.unlink(missing_ok=True)  # after the result: the UI waits for it
                last_git = time.monotonic()
        for job in pending():
            if job.get("source") == "git" and not git_mode():
                continue
            job_for(job).apply()
        time.sleep(15)


if __name__ == "__main__":
    sys.exit(main())
