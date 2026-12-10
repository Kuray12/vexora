"""S3-compatible object storage (AWS S3, MinIO, Wasabi, Cloudflare R2, Backblaze B2, …).

boto3 is synchronous; calls run in a worker thread. TLS is always verified (system trust
store, or a configured private CA for self-hosted MinIO).
"""

from __future__ import annotations

import asyncio
import os
import tempfile
import uuid
from typing import Any

from vexora.integrations.connectors.base import CheckResult, ConnectorError, TestResult


class S3Store:
    vendor = "s3"

    def __init__(
        self,
        *,
        endpoint_url: str | None,
        region: str,
        bucket: str,
        prefix: str,
        path_style: bool,
        ca_pem: str | None,
        access_key_id: str,
        secret_access_key: str,
        client: Any = None,
    ) -> None:
        self.bucket, self.prefix = bucket, prefix.strip("/")
        self._ca_file: str | None = None
        if client is not None:  # tests
            self._client = client
            return
        import boto3
        from botocore.config import Config

        verify: Any = True
        if ca_pem:
            fd, self._ca_file = tempfile.mkstemp(suffix=".pem")
            with os.fdopen(fd, "w") as f:
                f.write(ca_pem)
            verify = self._ca_file
        self._client = boto3.client(
            "s3",
            endpoint_url=endpoint_url or None,
            region_name=region or None,
            aws_access_key_id=access_key_id,
            aws_secret_access_key=secret_access_key,
            verify=verify,
            config=Config(
                s3={"addressing_style": "path" if path_style else "auto"},
                signature_version="s3v4",
                connect_timeout=10,
                read_timeout=60,
                retries={"max_attempts": 3, "mode": "standard"},
            ),
        )

    def key(self, name: str) -> str:
        return f"{self.prefix}/{name}" if self.prefix else name

    async def _call(self, fn: str, **kw: Any) -> Any:
        try:
            return await asyncio.to_thread(getattr(self._client, fn), **kw)
        except Exception as exc:  # botocore errors carry no secrets
            code = (
                getattr(exc, "response", {}).get("Error", {}).get("Code")
                if hasattr(exc, "response")
                else None
            )
            raise ConnectorError(f"{fn}: {code or type(exc).__name__}: {str(exc)[:300]}") from exc

    async def put(self, key: str, data: bytes) -> None:
        await self._call(
            "put_object",
            Bucket=self.bucket,
            Key=key,
            Body=data,
            ContentType="application/octet-stream",
        )

    async def get(self, key: str) -> bytes:
        r = await self._call("get_object", Bucket=self.bucket, Key=key)
        return await asyncio.to_thread(r["Body"].read)  # type: ignore[no-any-return]

    async def delete(self, key: str) -> None:
        await self._call("delete_object", Bucket=self.bucket, Key=key)

    async def test_connection(self) -> TestResult:
        checks: list[CheckResult] = []
        probe = self.key(f".vexora-probe-{uuid.uuid4().hex}")
        steps = [
            ("write", "Write an object", lambda: self.put(probe, b"vexora")),
            ("read", "Read it back", lambda: self.get(probe)),
            ("delete", "Delete it", lambda: self.delete(probe)),
        ]
        try:
            await self._call("head_bucket", Bucket=self.bucket)
            checks.append(
                CheckResult(
                    "bucket",
                    f"Bucket '{self.bucket}' reachable",
                    True,
                    "credentials accepted, TLS verified",
                )
            )
        except ConnectorError as exc:
            checks.append(
                CheckResult("bucket", f"Bucket '{self.bucket}' reachable", False, str(exc))
            )
            return TestResult(False, checks)
        for k, label, fn in steps:
            try:
                out = await fn()
                ok = k != "read" or out == b"vexora"
                checks.append(CheckResult(k, label, ok, "ok" if ok else "content mismatch"))
            except ConnectorError as exc:
                checks.append(CheckResult(k, label, False, str(exc)))
                return TestResult(False, checks)
        return TestResult(all(c.ok for c in checks), checks)

    async def aclose(self) -> None:
        if self._ca_file:
            try:
                os.unlink(self._ca_file)
            except OSError:
                pass
