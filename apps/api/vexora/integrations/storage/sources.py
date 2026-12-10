"""Storage provider catalogue (connector kind ``storage``): S3-compatible services."""

from __future__ import annotations

import re
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from vexora.integrations.connectors import tls
from vexora.integrations.connectors.vendors import FieldSpec, SyncOptions, VendorSpec, register
from vexora.integrations.storage.s3 import S3Store


class S3Config(SyncOptions):
    endpoint_url: str | None = Field(default=None, max_length=300)
    region: str = Field(default="us-east-1", pattern=r"^[a-z0-9-]{0,40}$")
    bucket: str = Field(pattern=r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
    prefix: str = Field(default="vexora", pattern=r"^[A-Za-z0-9!_.*'()/-]{0,200}$")
    path_style: bool = False
    ca_pem: str | None = Field(default=None, max_length=20000)

    @field_validator("endpoint_url")
    @classmethod
    def _https(cls, v: str | None) -> str | None:
        v = (v or "").strip().rstrip("/")
        if not v:
            return None
        if not re.match(r"^https://[A-Za-z0-9.-]+(:\d+)?$", v):
            raise ValueError("an https:// endpoint, e.g. https://minio.example:9000")
        return v

    @field_validator("ca_pem")
    @classmethod
    def _ca(cls, v: str | None) -> str | None:
        if v and v.strip():
            tls.validate_ca_pem(v.strip())
            return v.strip()
        return None


class S3Credentials(BaseModel):
    model_config = ConfigDict(extra="forbid")
    access_key_id: str = Field(min_length=3, max_length=200)
    secret_access_key: str = Field(min_length=8, max_length=500)


async def _health(*a: Any, **kw: Any) -> Any:
    from vexora.automation.response.sources import health_check

    return await health_check(*a, **kw)


def _fields(endpoint: FieldSpec | None, region_default: str, path_style: bool) -> list[FieldSpec]:
    return [
        *([endpoint] if endpoint else []),
        FieldSpec(
            "bucket",
            "Bucket",
            placeholder="vexora-evidence",
            help="Create the bucket first; enable versioning / object lock for evidence.",
        ),
        FieldSpec("region", "Region", default=region_default, required=False),
        FieldSpec(
            "access_key_id",
            "Access key ID",
            target="credentials",
            help="A key limited to this bucket (get, put, delete, list).",
        ),
        FieldSpec("secret_access_key", "Secret access key", "password", target="credentials"),
        FieldSpec("prefix", "Key prefix", default="vexora", required=False, advanced=True),
        FieldSpec(
            "path_style",
            "Path-style addressing",
            "select",
            required=False,
            advanced=True,
            default="true" if path_style else "false",
            options=["false", "true"],
        ),
        FieldSpec(
            "ca_pem",
            "Private CA (PEM)",
            "textarea",
            required=False,
            advanced=True,
            help="Only for a self-hosted endpoint with a private certificate authority.",
        ),
    ]


def _endpoint(placeholder: str, help_: str) -> FieldSpec:
    return FieldSpec("endpoint_url", "Endpoint URL", "url", placeholder=placeholder, help=help_)


HEALTH = [
    FieldSpec(
        "sync_interval_seconds",
        "Health check interval (seconds)",
        "number",
        target="connector",
        required=False,
        advanced=True,
        default=3600,
    )
]


def _spec(
    vendor: str, label: str, description: str, fields: list[FieldSpec], setup: list[str]
) -> VendorSpec:
    return VendorSpec(
        vendor=vendor,
        product="s3",
        label=label,
        description=description,
        kind="storage",
        category="S3-compatible object storage",
        endpoint=False,
        config_model=S3Config,
        credentials_model=S3Credentials,
        fields=fields,
        factory=lambda cfg, cr, kw: S3Store(
            endpoint_url=cfg.endpoint_url,
            region=cfg.region,
            bucket=cfg.bucket,
            prefix=cfg.prefix,
            path_style=cfg.path_style,
            ca_pem=cfg.ca_pem,
            access_key_id=cr.access_key_id,
            secret_access_key=cr.secret_access_key,
            client=kw.get("client"),
        ),
        sync=_health,
        sync_fields=HEALTH,
        setup=setup,
        validation="Uses the AWS SDK (boto3) S3 API; validated against MinIO in tests only "
        "with a stub client",
    )


SPECS = [
    _spec(
        "aws",
        "Amazon S3",
        "AWS S3 buckets in any region.",
        _fields(None, "ap-southeast-3", False),
        [
            "IAM user or role limited to the bucket: s3:GetObject, PutObject, DeleteObject, "
            "ListBucket."
        ],
    ),
    _spec(
        "minio",
        "MinIO (self-hosted)",
        "On-premises MinIO or any self-hosted S3 server.",
        _fields(
            _endpoint("https://minio.example:9000", "Your MinIO API endpoint (https)."),
            "us-east-1",
            True,
        ),
        [
            "Create a bucket and an access key with a policy limited to it.",
            "Use a private CA (advanced) if MinIO's certificate is not publicly trusted.",
        ],
    ),
    _spec(
        "wasabi",
        "Wasabi",
        "Wasabi hot cloud storage.",
        _fields(
            _endpoint(
                "https://s3.ap-southeast-1.wasabisys.com",
                "The service URL of your bucket's region.",
            ),
            "ap-southeast-1",
            False,
        ),
        ["Create a sub-user and policy limited to the bucket."],
    ),
    _spec(
        "cloudflare",
        "Cloudflare R2",
        "Cloudflare R2 (no egress fees).",
        _fields(
            _endpoint(
                "https://<account-id>.r2.cloudflarestorage.com",
                "R2 → S3 API endpoint of your account.",
            ),
            "auto",
            False,
        ),
        ["R2 → Manage API tokens: Object Read & Write, limited to the bucket."],
    ),
    _spec(
        "backblaze",
        "Backblaze B2",
        "Backblaze B2 through its S3-compatible API.",
        _fields(
            _endpoint(
                "https://s3.us-west-004.backblazeb2.com",
                "The bucket's S3 endpoint shown in the B2 console.",
            ),
            "us-west-004",
            False,
        ),
        ["Create an application key restricted to the bucket."],
    ),
    _spec(
        "s3compat",
        "Other S3-compatible",
        "Any other service implementing the S3 API.",
        _fields(_endpoint("https://s3.example.com", "S3 API endpoint (https)."), "us-east-1", True),
        ["Bucket-scoped access key with get, put, delete and list."],
    ),
]
register(SPECS)
