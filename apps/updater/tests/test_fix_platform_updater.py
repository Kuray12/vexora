"""F17 (signed channel re-checked by the updater) and NV07 (offline bundle verified strictly,
the daemon's post-load image bound to the signed digest). No real Docker is touched."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import sys
import tarfile
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import updater as up

API_CFG, WEB_CFG = b'{"architecture":"amd64","x":"api"}', b'{"architecture":"amd64","x":"web"}'
EVIL_CFG = b'{"architecture":"amd64","x":"evil"}'
API_REF, WEB_REF = "reg/vexora-api:1.1.0", "reg/vexora-web:1.1.0"


def dg(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


API_ID, WEB_ID = dg(API_CFG), dg(WEB_CFG)
SIGNED = {API_REF: API_ID, WEB_REF: WEB_ID}


def sign(key: Ed25519PrivateKey, channel: str = "stable") -> dict[str, Any]:
    pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    m = {
        "schema_version": 1,
        "product": "vexora",
        "version": "1.1.0",
        "channel": channel,
        "released_at": "2026-12-01",
        "min_upgrade_from": "1.0.0",
        "severity": "bugfix",
        "summary": "fixes",
        "notes": "",
        "images": {"api": {"ref": API_REF, "id": API_ID}, "web": {"ref": WEB_REF, "id": WEB_ID}},
    }
    body = json.dumps(m, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return {
        "manifest": m,
        "signature": base64.b64encode(key.sign(body)).decode(),
        "key_id": hashlib.sha256(pub).hexdigest()[:16],
    }


def blob_name(data: bytes) -> str:
    return "blobs/sha256/" + hashlib.sha256(data).hexdigest()


def archive(
    path: Path,
    manifest: Any = None,
    *,
    index: Any = None,
    extra: list[tuple[str, bytes]] | None = None,
    raw_manifest: bytes | None = None,
) -> Path:
    if manifest is None:
        manifest = [
            {"Config": blob_name(API_CFG), "RepoTags": [API_REF], "Layers": []},
            {"Config": blob_name(WEB_CFG), "RepoTags": [WEB_REF], "Layers": []},
        ]
    files = [(blob_name(c), c) for c in (API_CFG, WEB_CFG, EVIL_CFG)]
    files.append(("manifest.json", raw_manifest or json.dumps(manifest).encode()))
    if index is not None:
        files.append(("index.json", json.dumps(index).encode()))
    files += extra or []
    with tarfile.open(path, "w") as tar:
        for name, data in files:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return path


def oci_manifest(cfg: bytes) -> bytes:
    return json.dumps(
        {"schemaVersion": 2, "config": {"digest": dg(cfg), "size": len(cfg)}, "layers": []}
    ).encode()


def descriptor(man: bytes, name: str) -> dict[str, Any]:
    return {
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "digest": dg(man),
        "size": len(man),
        "annotations": {
            "io.containerd.image.name": "docker.io/" + name,
            "org.opencontainers.image.ref.name": name.rsplit(":", 1)[1],
        },
    }


# --------------------------------------------------------------------------- verify_bundle


def test_classic_bundle_with_exactly_the_signed_images(tmp_path) -> None:  # type: ignore[no-untyped-def]
    acc = up.verify_bundle(archive(tmp_path / "i.tar"), SIGNED)
    assert acc == {API_REF: {API_ID}, WEB_REF: {WEB_ID}}


@pytest.mark.parametrize(
    "manifest, match",
    [
        (  # an unsigned extra tag on a signed image
            [
                {"Config": blob_name(API_CFG), "RepoTags": [API_REF, "reg/vexora-api:1.0.0"]},
                {"Config": blob_name(WEB_CFG), "RepoTags": [WEB_REF]},
            ],
            "exactly one tag",
        ),
        (  # an unsigned extra image
            [
                {"Config": blob_name(API_CFG), "RepoTags": [API_REF]},
                {"Config": blob_name(WEB_CFG), "RepoTags": [WEB_REF]},
                {"Config": blob_name(EVIL_CFG), "RepoTags": ["nginx:latest"]},
            ],
            "exactly the signed images",
        ),
        (  # the same signed ref twice (which one docker keeps is not ours to guess)
            [
                {"Config": blob_name(API_CFG), "RepoTags": [API_REF]},
                {"Config": blob_name(EVIL_CFG), "RepoTags": ["docker.io/" + API_REF]},
            ],
            "twice",
        ),
        (  # signed ref with a substituted config
            [
                {"Config": blob_name(EVIL_CFG), "RepoTags": [API_REF]},
                {"Config": blob_name(WEB_CFG), "RepoTags": [WEB_REF]},
            ],
            "does not match the signature",
        ),
        ([{"Config": blob_name(API_CFG), "RepoTags": [API_REF]}], "does not contain"),
    ],
)
def test_bundle_manifest_must_cover_only_signed_tags(tmp_path, manifest, match) -> None:  # type: ignore[no-untyped-def]
    with pytest.raises(up.UpdateFailed, match=match):
        up.verify_bundle(archive(tmp_path / "i.tar", manifest), SIGNED)


def test_case_variant_or_duplicate_keys_are_refused(tmp_path) -> None:  # type: ignore[no-untyped-def]
    # Go's encoding/json would read "repoTags" (case-insensitive); Python would not
    api, web = blob_name(API_CFG), blob_name(WEB_CFG)
    sneaky = (
        f'[{{"Config":"{api}","RepoTags":["{API_REF}"],"repoTags":["evil:1"]}},'
        f'{{"Config":"{web}","RepoTags":["{WEB_REF}"]}}]'
    ).encode()
    with pytest.raises(up.UpdateFailed, match="repeats the key"):
        up.verify_bundle(archive(tmp_path / "a.tar", raw_manifest=sneaky), SIGNED)
    lower = json.dumps(
        [
            {"config": blob_name(EVIL_CFG), "Config": blob_name(API_CFG), "RepoTags": [API_REF]},
        ]
    ).encode()
    with pytest.raises(up.UpdateFailed):
        up.verify_bundle(archive(tmp_path / "b.tar", raw_manifest=lower), SIGNED)
    only_lower = json.dumps([{"Config": blob_name(API_CFG), "repotags": [API_REF]}]).encode()
    with pytest.raises(up.UpdateFailed, match="non-canonical"):
        up.verify_bundle(archive(tmp_path / "c.tar", raw_manifest=only_lower), SIGNED)


def test_duplicate_archive_member_is_refused(tmp_path) -> None:  # type: ignore[no-untyped-def]
    evil = json.dumps([{"Config": blob_name(EVIL_CFG), "RepoTags": [API_REF]}]).encode()
    path = archive(tmp_path / "i.tar", extra=[("./manifest.json", evil)])
    with pytest.raises(up.UpdateFailed, match="twice"):
        up.verify_bundle(path, SIGNED)


def test_oci_index_is_verified_and_its_digests_accepted(tmp_path) -> None:  # type: ignore[no-untyped-def]
    api_man, web_man = oci_manifest(API_CFG), oci_manifest(WEB_CFG)
    index = {
        "schemaVersion": 2,
        "manifests": [descriptor(api_man, API_REF), descriptor(web_man, WEB_REF)],
    }
    blobs = [(blob_name(api_man), api_man), (blob_name(web_man), web_man)]
    acc = up.verify_bundle(archive(tmp_path / "ok.tar", index=index, extra=blobs), SIGNED)
    assert acc == {API_REF: {API_ID, dg(api_man)}, WEB_REF: {WEB_ID, dg(web_man)}}

    # index.json (what the containerd store reads) maps the signed name to other content
    evil_man = oci_manifest(EVIL_CFG)
    bad = {"schemaVersion": 2, "manifests": [descriptor(evil_man, API_REF)]}
    with pytest.raises(up.UpdateFailed, match="index does not match"):
        up.verify_bundle(
            archive(tmp_path / "bad.tar", index=bad, extra=[(blob_name(evil_man), evil_man)]),
            SIGNED,
        )
    # index.json names an unsigned image
    other = {"schemaVersion": 2, "manifests": [descriptor(api_man, "nginx:latest")]}
    with pytest.raises(up.UpdateFailed, match="not part of the signed release"):
        up.verify_bundle(archive(tmp_path / "o.tar", index=other, extra=blobs), SIGNED)
    # an unnamed descriptor
    unnamed = {"schemaVersion": 2, "manifests": [{"digest": dg(api_man), "size": 1}]}
    with pytest.raises(up.UpdateFailed, match="without a name"):
        up.verify_bundle(archive(tmp_path / "u.tar", index=unnamed, extra=blobs), SIGNED)


def test_legacy_repositories_file_may_name_signed_tags_only(tmp_path) -> None:  # type: ignore[no-untyped-def]
    repos = json.dumps({"nginx": {"latest": "abc"}}).encode()
    with pytest.raises(up.UpdateFailed, match="not part of the signed release"):
        up.verify_bundle(archive(tmp_path / "r.tar", extra=[("repositories", repos)]), SIGNED)


# --------------------------------------------------------------------------- Job.apply


class Docker:
    """Scripted docker: ``loaded`` is the image ID each ref has after ``docker load``."""

    def __init__(self, loaded: dict[str, str], load_output: str = "") -> None:
        self.cmds: list[str] = []
        self.loaded, self.load_output, self.did_load = loaded, load_output, False

    def __call__(self, cmd: list[str]) -> tuple[int, str]:
        c = " ".join(cmd)
        self.cmds.append(c)
        if c.startswith("docker load"):
            self.did_load = True
            return 0, self.load_output
        if "image inspect" in c:
            ref = cmd[-1]
            if not self.did_load or ref not in self.loaded:
                return 1, "no such image"
            return 0, self.loaded[ref]
        if "run --rm --no-deps migrate" in c:
            return 0, "ok"
        if "ps -q api" in c:
            return 0, "cid\n"
        if c.startswith("docker inspect"):
            env = (up.PROJECT / ".env").read_text()
            running = self.loaded[API_REF] if "VEXORA_VERSION=1.1.0" in env else "sha256:old"
            return 0, f"{running} healthy"
        return 0, ""


@pytest.fixture
def env(tmp_path, monkeypatch):  # type: ignore[no-untyped-def]
    key = Ed25519PrivateKey.generate()
    pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    keys = tmp_path / "keys"
    keys.mkdir()
    (keys / "test.pub").write_text(base64.b64encode(pub).decode())
    project = tmp_path / "project"
    project.mkdir()
    (project / ".env").write_text("VEXORA_VERSION=1.0.0\n")
    monkeypatch.setattr(up, "UPDATES", tmp_path / "updates")
    monkeypatch.setattr(up, "PROJECT", project)
    monkeypatch.setattr(up, "KEYS_DIR", keys)
    monkeypatch.setattr(up, "HEALTH_TIMEOUT", 1)
    monkeypatch.setattr(up.time, "sleep", lambda s: None)
    return key, project


def offline_job(key: Ed25519PrivateKey, tmp: Path, **kw: Any) -> dict[str, Any]:
    bundles = up.UPDATES / "bundles"
    bundles.mkdir(parents=True, exist_ok=True)
    images = archive(tmp / "images.tar", **kw)
    with tarfile.open(bundles / "b.tar", "w") as tar:
        tar.add(images, arcname="images.tar")
    return {
        "id": "j1",
        "version": "1.1.0",
        "source": "offline",
        "bundle": "b.tar",
        "channel": "stable",
        "release": sign(key),
    }


def test_offline_install_succeeds_when_the_daemon_has_the_signed_config(env, tmp_path) -> None:  # type: ignore[no-untyped-def]
    key, project = env
    d = Docker({API_REF: API_ID, WEB_REF: WEB_ID}, f"Loaded image: {API_REF}\n")
    res = up.Job(offline_job(key, tmp_path), d).apply()
    assert res["state"] == "succeeded", res
    assert "VEXORA_VERSION=1.1.0" in (project / ".env").read_text()


def test_daemon_image_differing_from_the_signed_digest_is_refused(env, tmp_path) -> None:  # type: ignore[no-untyped-def]
    # the Python parse of manifest.json agrees, but the daemon ended up with other content
    key, project = env
    d = Docker({API_REF: dg(EVIL_CFG), WEB_REF: WEB_ID})
    res = up.Job(offline_job(key, tmp_path), d).apply()
    assert res["state"] == "failed" and "api image was not loaded" in res["error"], res
    assert not any("pg_dump" in c or "migrate" in c for c in d.cmds)
    assert "VEXORA_VERSION=1.0.0" in (project / ".env").read_text()


def test_unsigned_tag_reported_by_docker_load_is_removed(env, tmp_path) -> None:  # type: ignore[no-untyped-def]
    key, _ = env
    d = Docker({API_REF: API_ID, WEB_REF: WEB_ID}, "Loaded image: nginx:1.27-alpine\n")
    res = up.Job(offline_job(key, tmp_path), d).apply()
    assert res["state"] == "failed" and "unsigned image tags" in res["error"]
    assert "docker image rm --no-prune nginx:1.27-alpine" in d.cmds
    assert not any("migrate" in c for c in d.cmds)


def test_bundle_with_unsigned_extra_image_is_never_loaded(env, tmp_path) -> None:  # type: ignore[no-untyped-def]
    key, _ = env
    manifest = [
        {"Config": blob_name(API_CFG), "RepoTags": [API_REF]},
        {"Config": blob_name(WEB_CFG), "RepoTags": [WEB_REF]},
        {"Config": blob_name(EVIL_CFG), "RepoTags": ["reg/vexora-api:1.0.0"]},
    ]
    d = Docker({API_REF: API_ID, WEB_REF: WEB_ID})
    res = up.Job(offline_job(key, tmp_path, manifest=manifest), d).apply()
    assert res["state"] == "failed" and "offline bundle rejected" in res["error"]
    assert not any(c.startswith("docker load") for c in d.cmds)
    assert not (up.UPDATES / "bundles" / "b-images.tar").exists()


# --------------------------------------------------------------------------- channel


def test_updater_rechecks_the_signed_channel(env) -> None:  # type: ignore[no-untyped-def]
    key, _ = env
    keys = up.trusted_keys()
    beta = sign(key, "beta")
    with pytest.raises(up.UpdateFailed, match="beta channel"):
        up.verify(beta, keys, "stable")
    with pytest.raises(up.UpdateFailed, match="beta channel"):
        up.verify(beta, keys, None)  # a job without a channel is treated as stable
    assert up.verify(beta, keys, "beta")["channel"] == "beta"
    assert up.verify(sign(key, "stable"), keys, "beta")["channel"] == "stable"
    job = {"id": "j2", "version": "1.1.0", "source": "online", "channel": "stable"}
    res = up.Job({**job, "release": beta}, Docker({})).apply()
    assert res["state"] == "failed" and "beta channel" in res["error"]
