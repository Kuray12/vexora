"""Large-body uploads are read only after authentication and authorization (audit F03).

The evidence and offline-bundle endpoints used File()/Form() parameters, so FastAPI parsed and
spooled the multipart body before the permission dependency ran. They now take the Request and
parse it in the handler, under a byte cap, with a cheap Content-Length pre-check.
"""

from __future__ import annotations

import hashlib
from collections.abc import AsyncIterator
from typing import Any

from httpx import ASGITransport, AsyncClient

from tests.conftest import login, make_user
from vexora.core.system import router as system_router
from vexora.soc_operations.incidents import router as incidents_router

BOUNDARY = "vexoraboundary"
CTYPE = f"multipart/form-data; boundary={BOUNDARY}"


def _multipart(fields: dict[str, str], file: tuple[str, bytes] | None) -> bytes:
    out = b""
    for k, v in fields.items():
        out += (
            f'--{BOUNDARY}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'
        ).encode()
    if file:
        name, data = file
        out += (
            (
                f"--{BOUNDARY}\r\nContent-Disposition: form-data; "
                f'name="file"; filename="{name}"\r\nContent-Type: application/octet-stream\r\n\r\n'
            ).encode()
            + data
            + b"\r\n"
        )
    return out + f"--{BOUNDARY}--\r\n".encode()


class Tracked:
    """Async body that records whether the server pulled any of it."""

    def __init__(self, body: bytes, chunk: int = 64 * 1024) -> None:
        self.body, self.chunk, self.pulled = body, chunk, 0

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for i in range(0, len(self.body), self.chunk):
            self.pulled += 1
            yield self.body[i : i + self.chunk]


async def _incident(c: AsyncClient) -> str:
    r = await c.post("/api/v1/incidents", json={"title": "TEST upload gate"})
    assert r.status_code == 201, r.text
    return str(r.json()["id"])


async def test_evidence_body_not_read_without_permission(app) -> None:  # type: ignore[no-untyped-def]
    t = ASGITransport(app=app)
    async with (
        AsyncClient(transport=t, base_url="http://testserver") as ir,
        AsyncClient(transport=t, base_url="http://testserver") as aud,
        AsyncClient(transport=t, base_url="http://testserver") as anon,
    ):
        await login(ir, await make_user("incident_responder"))
        await login(aud, await make_user("auditor"))
        iid = await _incident(ir)
        url = f"/api/v1/incidents/{iid}/evidence"
        body = _multipart({"description": "x"}, ("a.bin", b"A" * 300_000))

        for client, expected in ((anon, {401, 403}), (aud, {403})):
            tracked = Tracked(body)
            r = await client.post(url, content=tracked, headers={"Content-Type": CTYPE})
            assert r.status_code in expected, r.text
            assert tracked.pulled == 0, "body was read before the permission check"

        # authorised: same field names and response as before
        tracked = Tracked(body)
        r = await ir.post(url, content=tracked, headers={"Content-Type": CTYPE})
        assert r.status_code == 201, r.text
        assert r.json()["sha256"] == hashlib.sha256(b"A" * 300_000).hexdigest()
        assert tracked.pulled > 0
        detail = (await ir.get(f"/api/v1/incidents/{iid}")).json()
        assert detail["evidence"][0]["description"] == "x"


async def test_evidence_size_and_shape_checks(app, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as ir:
        await login(ir, await make_user("incident_responder"))
        iid = await _incident(ir)
        url = f"/api/v1/incidents/{iid}/evidence"

        # declared Content-Length over the cap: 413, body never read
        tracked = Tracked(_multipart({}, ("a.bin", b"A")))
        r = await ir.post(
            url,
            content=tracked,
            headers={"Content-Type": CTYPE, "Content-Length": str(60 * 1024 * 1024)},
        )
        assert r.status_code == 413 and r.json()["error"]["code"] == "payload_too_large"
        assert tracked.pulled == 0

        # streamed (chunked, no Content-Length) body growing past the cap is cut off with 413
        monkeypatch.setattr(incidents_router, "EVIDENCE_BODY_MAX", 200_000)
        tracked = Tracked(_multipart({}, ("a.bin", b"A" * 500_000)))
        r = await ir.post(url, content=tracked, headers={"Content-Type": CTYPE})
        assert r.status_code == 413, r.text
        monkeypatch.undo()

        # missing file, wrong content type, over-long description: 422
        r = await ir.post(
            url, content=_multipart({"description": "x"}, None), headers={"Content-Type": CTYPE}
        )
        assert r.status_code == 422, r.text
        r = await ir.post(url, json={"file": "x"})
        assert r.status_code == 422, r.text
        r = await ir.post(
            url,
            files={"file": ("x.txt", b"x", "text/plain")},
            data={"description": "d" * 2001},
        )
        assert r.status_code == 422, r.text
        # two files are refused
        two = _multipart({}, ("a", b"1")).replace(f"--{BOUNDARY}--\r\n".encode(), b"") + (
            _multipart({}, ("b", b"2"))
        )
        r = await ir.post(url, content=two, headers={"Content-Type": CTYPE})
        assert r.status_code == 422, r.text


async def test_bundle_body_not_read_without_permission(app, monkeypatch, tmp_path) -> None:  # type: ignore[no-untyped-def]
    reached: list[Any] = []

    async def fake_accept(db: Any, actor: Any, path: Any) -> dict[str, Any]:
        reached.append(path.read_bytes())
        return {"source": "offline"}

    monkeypatch.setattr(system_router.updates, "accept_bundle", fake_accept)
    monkeypatch.setattr(system_router.updates, "updates_dir", lambda: tmp_path)
    t = ASGITransport(app=app)
    async with (
        AsyncClient(transport=t, base_url="http://testserver") as admin,
        AsyncClient(transport=t, base_url="http://testserver") as l2,
        AsyncClient(transport=t, base_url="http://testserver") as anon,
    ):
        await login(admin, await make_user("administrator"))
        await login(l2, await make_user("soc_analyst_l2"))
        url = "/api/v1/system/updates/bundle"
        body = _multipart({}, ("b.tar", b"T" * 300_000))
        for client, expected in ((anon, {401, 403}), (l2, {403})):
            tracked = Tracked(body)
            r = await client.post(url, content=tracked, headers={"Content-Type": CTYPE})
            assert r.status_code in expected, r.text
            assert tracked.pulled == 0, "bundle body was read before the permission check"
        assert reached == []

        # declared size over 8 GB: 413 before auth and without reading
        tracked = Tracked(body)
        r = await anon.post(
            url,
            content=tracked,
            headers={"Content-Type": CTYPE, "Content-Length": str(9 * 1024**3)},
        )
        assert r.status_code == 413 and tracked.pulled == 0

        tracked = Tracked(body)
        r = await admin.post(url, content=tracked, headers={"Content-Type": CTYPE})
        assert r.status_code == 202 and r.json() == {"source": "offline"}, r.text
        assert reached == [b"T" * 300_000]

        monkeypatch.setattr(system_router, "MAX_BUNDLE_BODY", 100_000)
        r = await admin.post(url, content=Tracked(body), headers={"Content-Type": CTYPE})
        assert r.status_code == 413, r.text
        r = await admin.post(url, content=_multipart({}, None), headers={"Content-Type": CTYPE})
        assert r.status_code == 422, r.text
        # the file part is streamed into bundles/ directly; refused uploads leave nothing behind
        # (the one file left is the accepted upload, which the fake accept_bundle keeps)
        kept = list((tmp_path / "bundles").iterdir())
        assert len(kept) == 1 and kept[0].read_bytes() == b"T" * 300_000
