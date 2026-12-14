"""object storage (S3-compatible, client-side encrypted) and incident evidence."""

from __future__ import annotations

import hashlib
import io
import uuid
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete, select, text
from sqlalchemy.exc import DBAPIError

from tests.conftest import SYSTEM, login, make_user
from vexora.db.session import get_sessionmaker
from vexora.integrations.connectors import service as isvc
from vexora.integrations.connectors import vendors
from vexora.integrations.connectors.models import Connector
from vexora.integrations.storage import service as storage
from vexora.integrations.storage.models import StoredObject
from vexora.integrations.storage.s3 import S3Store


class FakeS3:
    """In-memory stand-in for a boto3 S3 client."""

    def __init__(self) -> None:
        self.objects: dict[str, bytes] = {}

    def head_bucket(self, Bucket: str) -> dict[str, Any]:
        return {}

    def put_object(self, Bucket: str, Key: str, Body: bytes, ContentType: str) -> None:
        self.objects[Key] = Body

    def get_object(self, Bucket: str, Key: str) -> dict[str, Any]:
        if Key not in self.objects:
            raise KeyError("NoSuchKey")
        return {"Body": io.BytesIO(self.objects[Key])}

    def delete_object(self, Bucket: str, Key: str) -> None:
        self.objects.pop(Key, None)


def test_seal_is_authenticated_and_bound_to_the_object() -> None:
    oid = uuid.uuid4()
    blob = storage.seal(oid, b"evidence bytes")
    assert b"evidence bytes" not in blob and storage.unseal(oid, blob) == b"evidence bytes"
    with pytest.raises(storage.StorageError, match="authentication"):
        storage.unseal(uuid.uuid4(), blob)  # copied under another object's ID
    with pytest.raises(storage.StorageError, match="authentication"):
        storage.unseal(oid, blob[:-1] + bytes([blob[-1] ^ 1]))


async def test_s3_store_connection_test() -> None:
    s = S3Store(
        endpoint_url=None,
        region="",
        bucket="b",
        prefix="vx",
        path_style=False,
        ca_pem=None,
        access_key_id="x",
        secret_access_key="y",
        client=FakeS3(),
    )
    res = await s.test_connection()
    assert res.ok and [c.key for c in res.checks] == ["bucket", "write", "read", "delete"]


def test_catalogue() -> None:
    assert {v.vendor for v in vendors.of_kind("storage")} == {
        "aws",
        "minio",
        "wasabi",
        "cloudflare",
        "backblaze",
        "s3compat",
    }
    cfg = vendors.get("minio", "s3").config_model
    with pytest.raises(ValueError):
        cfg(bucket="evidence", endpoint_url="http://minio:9000")  # https only


@pytest.fixture
async def bucket(monkeypatch) -> Any:  # type: ignore[no-untyped-def]
    fake = FakeS3()
    orig = isvc.build_adapter
    monkeypatch.setattr(
        isvc,
        "build_adapter",
        lambda c, **kw: orig(c, client=fake) if c.kind == "storage" else orig(c, **kw),
    )
    spec = vendors.get("minio", "s3")
    async with get_sessionmaker()() as db:
        await db.execute(delete(Connector).where(Connector.kind == "storage"))
        c = Connector(
            id=uuid.uuid4(),
            name=f"MinIO {uuid.uuid4().hex[:4]}",
            kind="storage",
            vendor="minio",
            product="s3",
            enabled=True,
            config=spec.config_model(
                bucket="evidence", endpoint_url="https://minio.example:9000"
            ).model_dump(),
            credentials_encrypted=isvc._encrypt_credentials(
                spec.credentials_model(access_key_id="key", secret_access_key="secret12")
            ),
            last_test_result={"ok": True, "checks": []},
            sync_interval_seconds=3600,
        )
        db.add(c)
        await db.commit()
    yield c, fake
    async with get_sessionmaker()() as db:
        await db.execute(delete(StoredObject).where(StoredObject.connector_id == c.id))
        await db.execute(delete(Connector).where(Connector.id == c.id))
        await db.commit()


async def test_objects_go_encrypted_to_the_active_provider(bucket) -> None:  # type: ignore[no-untyped-def]
    c, fake = bucket
    async with get_sessionmaker()() as db:
        obj = await storage.put(db, SYSTEM, b"pcap bytes " * 100, purpose="evidence")
        await db.commit()
        assert obj.backend == "s3" and obj.encrypted and obj.connector_id == c.id
        (blob,) = fake.objects.values()
        assert b"pcap bytes" not in blob  # the provider only holds ciphertext
        _, data = await storage.get(db, obj.id)
        assert data == b"pcap bytes " * 100
        fake.objects[obj.object_key] = storage.seal(uuid.uuid4(), data)  # swapped object
        with pytest.raises(storage.StorageError):
            await storage.get(db, obj.id)
        # one active provider; a provider holding objects cannot be deleted
        spec = vendors.get("aws", "s3")
        other = Connector(
            id=uuid.uuid4(),
            name="S3 second",
            kind="storage",
            vendor="aws",
            product="s3",
            enabled=False,
            config=spec.config_model(bucket="other-bucket").model_dump(),
            last_test_result={"ok": True, "checks": []},
            sync_interval_seconds=3600,
        )
        db.add(other)
        await db.commit()
        from vexora.api.errors import Conflict

        with pytest.raises(Conflict, match="active storage provider"):
            await isvc.update(
                db,
                SYSTEM,
                other,
                name=None,
                config=None,
                credentials=None,
                enabled=True,
                sync_interval_seconds=None,
            )
        await db.delete(other)
        await db.commit()


async def test_incident_evidence_upload_download_and_immutability(app) -> None:  # type: ignore[no-untyped-def]
    async with get_sessionmaker()() as db:
        await db.execute(delete(Connector).where(Connector.kind == "storage"))
        await db.commit()
    t = ASGITransport(app=app)
    async with (
        AsyncClient(transport=t, base_url="http://testserver") as ir,
        AsyncClient(transport=t, base_url="http://testserver") as aud,
    ):
        await login(ir, await make_user("incident_responder"))
        await login(aud, await make_user("auditor"))
        inc = (await ir.post("/api/v1/incidents", json={"title": "TEST evidence"})).json()
        payload = b"<script>alert(1)</script> memory dump"
        r = await ir.post(
            f"/api/v1/incidents/{inc['id']}/evidence",
            files={"file": ("../../dump<1>.html", payload, "text/html")},
            data={"description": "RAM capture"},
        )
        assert r.status_code == 201, r.text
        ev = r.json()
        assert ev["sha256"] == hashlib.sha256(payload).hexdigest() and ev["backend"] == "database"
        assert "/" not in ev["filename"] and "<" not in ev["filename"]
        r = await aud.post(
            f"/api/v1/incidents/{inc['id']}/evidence", files={"file": ("x.txt", b"x", "text/plain")}
        )
        assert r.status_code == 403
        d = await aud.get(f"/api/v1/incidents/{inc['id']}/evidence/{ev['id']}/download")
        assert d.content == payload and d.headers["x-content-sha256"] == ev["sha256"]
        assert d.headers["content-type"] == "application/octet-stream"
        assert d.headers["content-disposition"].startswith("attachment;")
        detail = (await aud.get(f"/api/v1/incidents/{inc['id']}")).json()
        assert detail["evidence"][0]["description"] == "RAM capture"
        assert any(e["kind"] == "evidence" for e in detail["entries"])
        assert detail["response_actions"] == []
    async with get_sessionmaker()() as db:
        for stmt in (
            "DELETE FROM incident_evidence WHERE id = :i",
            "UPDATE incident_evidence SET filename = 'x' WHERE id = :i",
        ):
            with pytest.raises(DBAPIError, match="immutable"):
                await db.execute(text(stmt), {"i": ev["id"]})
            await db.rollback()
        logs = (
            await db.execute(
                text("SELECT action FROM audit_logs WHERE details->>'evidence' = :i"),
                {"i": ev["id"]},
            )
        ).all()
        assert {r[0] for r in logs} >= {"incident.evidence_add", "incident.evidence_download"}
        _ = select
