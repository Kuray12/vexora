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

Usage:  python updater.py run          (service loop)
        python updater.py apply FILE   (one job file, e.g. from a host shell / cron)
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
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

UPDATER_VERSION = "1.0.0"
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
SEMVER = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$")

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


def verify(signed: dict[str, Any], keys: dict[str, Ed25519PublicKey]) -> dict[str, Any]:
    """Independent re-verification (the updater does not trust the API's check)."""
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


def bundle_configs(images_tar: Path) -> dict[str, str]:
    """``docker save`` archive -> {tag: config digest}, from its manifest.json.

    The config blob is hashed here as well, so the digest is computed, not trusted.
    """
    out: dict[str, str] = {}
    with tarfile.open(images_tar) as tar:
        f = tar.extractfile("manifest.json")
        entries = json.loads(f.read()) if f else []
        for e in entries:
            cfg = tar.extractfile(e["Config"])
            if cfg is None:
                continue
            digest = "sha256:" + hashlib.sha256(cfg.read()).hexdigest()
            for tag in e.get("RepoTags") or []:
                out[tag] = digest
    return out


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

    def matches(self, ref: str, signed: str, offline: dict[str, str]) -> bool:
        """True when the local image for ``ref`` is the one whose config digest was signed."""
        local = self.image_id(ref)
        if local is None:
            return False
        if local == signed:
            return True
        if offline:
            return offline.get(ref) == signed  # bundle verified before `docker load`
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
            m = verify(self.job["release"], trusted_keys())
            current = env_value(before, "VEXORA_VERSION") or "0.0.0"
            if parse(m["version"]) <= parse(current):
                raise UpdateFailed(f"{m['version']} is not newer than {current}")
            if parse(m.get("min_upgrade_from", "0.0.0")) > parse(current):
                raise UpdateFailed(f"{m['version']} needs {m['min_upgrade_from']} first")
            self.step("verify", True, f"signed release {m['version']} (from {current})")
            self.preflight()

            images = m["images"]
            offline: dict[str, str] = {}
            if self.job.get("source") == "offline":
                bundle = UPDATES / "bundles" / str(self.job.get("bundle"))
                cmd, offline = self._load_bundle(bundle)
                for name, img in images.items():
                    if offline.get(img["ref"]) != img["id"]:
                        raise UpdateFailed(
                            f"{name} image in the bundle does not match the signature"
                        )
                self.must("load images", cmd)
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

    def _load_bundle(self, bundle: Path) -> tuple[list[str], dict[str, str]]:
        """Extract images.tar and read each tag's config digest from it (before loading)."""
        target = UPDATES / "bundles" / f"{bundle.stem}-images.tar"
        with tarfile.open(bundle) as tar:
            member = tar.getmember("images.tar")
            with tar.extractfile(member) as src, target.open("wb") as dst:  # type: ignore[union-attr]
                while chunk := src.read(8 * 1024 * 1024):
                    dst.write(chunk)
        return ["docker", "load", "-i", str(target)], bundle_configs(target)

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


# --------------------------------------------------------------------------- service


def heartbeat() -> None:
    UPDATES.mkdir(parents=True, exist_ok=True)
    (UPDATES / "updater.json").write_text(
        json.dumps({"version": UPDATER_VERSION, "at": now(), "keys": sorted(trusted_keys())}),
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


def main() -> int:
    cmd = sys.argv[1] if len(sys.argv) > 1 else "run"
    if cmd == "apply":
        res = Job(json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))).apply()
        print(json.dumps(res, indent=2))
        return 0 if res["state"] == "succeeded" else 1
    prepare_dirs()
    while True:
        heartbeat()
        for job in pending():
            Job(job).apply()
        time.sleep(15)


if __name__ == "__main__":
    sys.exit(main())
