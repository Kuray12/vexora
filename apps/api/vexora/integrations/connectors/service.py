"""Connector lifecycle: configuration, secrets, testing and incremental sync."""

from __future__ import annotations

import logging
import uuid
from datetime import timedelta
from typing import Any

from pydantic import BaseModel
from sqlalchemy import and_, exists, select
from sqlalchemy import update as sql_update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.ai_intelligence.orchestration import engine
from vexora.ai_intelligence.orchestration.triggers import SIGNALS, Trigger
from vexora.api.context import Actor
from vexora.api.errors import Conflict, ValidationFailed
from vexora.core.audit import service as audit
from vexora.core.security import crypto
from vexora.db.base import utcnow
from vexora.integrations.connectors import tls, vendors
from vexora.integrations.connectors.base import CanonicalAlert, ConnectorError, SIEMConnector
from vexora.integrations.connectors.models import Connector, ConnectorSyncJob
from vexora.soc_operations.alerts.models import SEVERITIES, Alert
from vexora.soc_operations.correlation import service as correlation
from vexora.soc_operations.triage.models import TriagePattern

log = logging.getLogger("vexora.integrations.connectors")

CRED_PURPOSE = "connector-credentials"
PAGE_SIZE = 500
MAX_PAGES_PER_SYNC = 20
OVERLAP_MS = 5 * 60 * 1000  # re-read 5 min each sync to catch late-indexed alerts
MAX_BACKOFF = timedelta(hours=1)
SYSTEM = Actor(user_id=None, label="connector-sync")
SEVERITY_RANK = {s: i for i, s in enumerate(reversed(SEVERITIES))}  # informational=0 … critical=4


# Re-exported for callers/tests that predate the vendor registry.
WazuhConfig = vendors.WazuhConfig
Credentials = vendors.UserPassword


def public_config(c: Connector) -> dict[str, Any]:
    cfg = dict(c.config)
    if cfg.get("ca_pem"):
        cfg["ca_pem_configured"] = True  # public certificate, not a secret
    return cfg


def _encrypt_credentials(creds: BaseModel) -> str:
    return crypto.encrypt(creds.model_dump_json(), purpose=CRED_PURPOSE)


def spec_of(c: Connector) -> vendors.VendorSpec:
    try:
        return vendors.get(c.vendor, c.product)
    except KeyError as exc:
        raise ConnectorError(f"no adapter for {c.vendor}/{c.product}") from exc


def parse_credentials(spec: vendors.VendorSpec, creds: BaseModel | dict[str, Any]) -> BaseModel:
    data = creds.model_dump() if isinstance(creds, BaseModel) else creds
    return spec.credentials_model.model_validate(data)


def build_adapter(c: Connector, **kw: Any) -> Any:
    spec = spec_of(c)
    if not c.credentials_encrypted:
        raise ConnectorError("no credentials configured")
    creds = spec.credentials_model.model_validate_json(
        crypto.decrypt(c.credentials_encrypted, purpose=CRED_PURPOSE)
    )
    cfg = spec.config_model.model_validate(c.config)
    adapter = spec.factory(cfg, creds, kw)
    if hasattr(adapter, "bind"):  # adapters whose state lives in VEXORA (blocklist feed)
        adapter.bind(c)
    return adapter


# --------------------------------------------------------------------------- #
# CRUD
# --------------------------------------------------------------------------- #


async def trust_on_first_use[TConfig: vendors.SyncOptions](config: TConfig) -> TConfig:
    """Pin the server certificate when no CA is configured (SSH known_hosts style).

    Only the certificate is fetched; no credentials are sent. Cloud vendors
    (no on-prem endpoint) use the system trust store and are returned as is.
    """
    hook = getattr(config, "trust_on_first_use", None)
    if hook is not None:  # e.g. SSH devices pin their host key
        return await hook()  # type: ignore[no-any-return]
    if (
        not isinstance(config, vendors.EndpointConfig)
        or config.plain_http
        or config.ca_pem
        or config.pinned_sha256
    ):
        return config
    try:
        info = await tls.probe_certificate(config.url)
    except OSError as exc:
        raise ValidationFailed(
            f"Could not reach {config.url} to retrieve its certificate: {exc}",
            code="certificate_unreachable",
        ) from exc
    return config.model_copy(
        update={
            "pinned_sha256": info.sha256,
            "trusted_certificate": {
                **info.as_dict(),
                "trusted_at": utcnow().isoformat(),
                "method": "trust_on_first_use",
            },
        }
    )


async def retrust(db: AsyncSession, actor: Actor, c: Connector) -> Connector:
    cfg = spec_of(c).config_model.model_validate(c.config)
    if not isinstance(cfg, vendors.EndpointConfig):
        raise Conflict(
            "This connector uses public cloud endpoints verified by the system trust store.",
            code="not_pinned",
        )
    if cfg.ca_pem:
        raise Conflict(
            "This connector trusts a CA; re-trust applies to pinned certificates only.",
            code="not_pinned",
        )
    old = cfg.pinned_sha256
    new_cfg = await trust_on_first_use(cfg.model_copy(update={"pinned_sha256": None}))
    c.config = new_cfg.model_dump()
    c.last_test_result = None  # the new certificate must pass a connection test
    audit.record(
        db,
        category="integrations",
        action="connector.retrust",
        actor=actor,
        resource_type="connector",
        resource_id=c.id,
        details={
            "old_sha256": old,
            "new_sha256": new_cfg.pinned_sha256,
            "subject": (new_cfg.trusted_certificate or {}).get("subject"),
        },
    )
    await db.commit()
    return c


async def create(
    db: AsyncSession,
    actor: Actor,
    *,
    name: str,
    config: vendors.SyncOptions,
    credentials: BaseModel | dict[str, Any],
    sync_interval_seconds: int,
) -> Connector:
    spec = vendors.for_config(config)
    credentials = parse_credentials(spec, credentials)
    if await db.scalar(select(Connector.id).where(Connector.name == name.strip())):
        raise Conflict("A connector with this name already exists.", code="connector_name_taken")
    config = await trust_on_first_use(config)
    endpoint = isinstance(config, vendors.EndpointConfig)
    c = Connector(
        id=uuid.uuid4(),
        name=name.strip(),
        kind=spec.kind,
        vendor=spec.vendor,
        product=spec.product,
        enabled=False,
        config=config.model_dump(),
        sync_interval_seconds=sync_interval_seconds,
        credentials_encrypted=_encrypt_credentials(credentials),
        credentials_updated_at=utcnow(),
        cursor={},
        health="unknown",
        created_by_id=actor.user_id,
    )
    db.add(c)
    audit.record(
        db,
        category="integrations",
        action="connector.create",
        actor=actor,
        resource_type="connector",
        resource_id=c.id,
        details={
            "name": c.name,
            "vendor": c.vendor,
            "product": c.product,
            "endpoint": getattr(config, "url", None) or getattr(config, "workspace_id", None),
            "account": vendors.credential_identity(credentials),
            "tls": ("ca" if config.ca_pem else "pinned") if endpoint else "system",  # type: ignore[attr-defined]
            "pinned_sha256": getattr(config, "pinned_sha256", None),
        },
    )
    await db.commit()
    return c


# Config fields that decide where the stored secret is sent (or how that peer is trusted).
# Changing one of them without re-entering the secret would let someone who cannot read
# the secret redirect it to a host of their choosing.
ENDPOINT_KEYS = (
    "url",
    "base_url",
    "endpoint_url",
    "host",
    "port",
    "server_name",
    "ca_pem",
    "pinned_sha256",
)


def _require_credentials_on_endpoint_change(
    spec: vendors.VendorSpec, c: Connector, config: dict[str, Any]
) -> None:
    if not c.credentials_encrypted or not spec.credentials_model.model_fields:
        return  # nothing stored that could follow the endpoint
    new_cfg = spec.config_model.model_validate({**c.config, **config}).model_dump()
    changed = sorted(
        k
        for k in ENDPOINT_KEYS
        if k in new_cfg and (k in config or k in c.config) and new_cfg.get(k) != c.config.get(k)
    )
    if changed:
        raise ValidationFailed(
            "Re-enter the credentials when changing where this connector connects to "
            f"({', '.join(changed)}). Stored credentials are never sent to a new endpoint.",
            code="credentials_required_on_endpoint_change",
        )


async def update(
    db: AsyncSession,
    actor: Actor,
    c: Connector,
    *,
    name: str | None,
    config: dict[str, Any] | None,
    credentials: BaseModel | dict[str, Any] | None,
    enabled: bool | None,
    sync_interval_seconds: int | None,
) -> Connector:
    changes: dict[str, Any] = {}
    spec = spec_of(c)
    if credentials is not None:
        credentials = parse_credentials(spec, credentials)
    elif config is not None:
        _require_credentials_on_endpoint_change(spec, c, config)
    if name is not None and name.strip() != c.name:
        if await db.scalar(
            select(Connector.id).where(Connector.name == name.strip(), Connector.id != c.id)
        ):
            raise Conflict(
                "A connector with this name already exists.", code="connector_name_taken"
            )
        changes["name"] = {"before": c.name, "after": name.strip()}
        c.name = name.strip()
    if config is not None:
        new_cfg = spec.config_model.model_validate({**c.config, **config})
        if (
            isinstance(new_cfg, vendors.EndpointConfig)
            and new_cfg.url != c.config.get("url")
            and not new_cfg.ca_pem
            and "pinned_sha256" not in config
        ):
            # A new endpoint gets its own trust-on-first-use pin; never reuse the old one.
            new_cfg = await trust_on_first_use(
                new_cfg.model_copy(update={"pinned_sha256": None, "trusted_certificate": None})
            )
        merged = new_cfg.model_dump()
        diff = {
            k: {"before": c.config.get(k), "after": v}
            for k, v in merged.items()
            if c.config.get(k) != v and k != "ca_pem"
        }
        if merged.get("ca_pem") != c.config.get("ca_pem"):
            diff["ca_pem"] = "changed"
        if any(merged.get(k) != c.config.get(k) for k in spec.cursor_keys):
            c.cursor = {}  # a different source restarts the cursor
            c.last_test_result = None  # and must pass a new connection test
            if c.enabled:
                c.enabled, c.next_sync_at = False, None
                changes["enabled"] = {"before": True, "after": False, "reason": "source changed"}
        c.config = merged
        if diff:
            changes["config"] = diff
    if credentials is not None:
        c.credentials_encrypted = _encrypt_credentials(credentials)
        c.credentials_updated_at = utcnow()
        changes["credentials"] = {
            "rotated": True,
            "account": vendors.credential_identity(credentials),
        }
    if sync_interval_seconds is not None and sync_interval_seconds != c.sync_interval_seconds:
        changes["sync_interval_seconds"] = {
            "before": c.sync_interval_seconds,
            "after": sync_interval_seconds,
        }
        c.sync_interval_seconds = sync_interval_seconds
    if enabled is not None and enabled != c.enabled:
        if enabled and not (c.last_test_result or {}).get("ok"):
            raise Conflict(
                "Run a successful connection test before enabling sync.", code="connector_untested"
            )
        if enabled and c.kind == "storage":
            other = await db.scalar(
                select(Connector.name).where(
                    Connector.kind == "storage", Connector.enabled.is_(True), Connector.id != c.id
                )
            )
            if other:
                raise Conflict(
                    f"'{other}' is the active storage provider; disable it first.",
                    code="storage_active",
                )
        changes["enabled"] = {"before": c.enabled, "after": enabled}
        c.enabled = enabled
        c.next_sync_at = utcnow() if enabled else None
    if changes:
        audit.record(
            db,
            category="integrations",
            action="connector.update",
            actor=actor,
            resource_type="connector",
            resource_id=c.id,
            details={"changes": changes},
        )
        await db.commit()
    return c


def _failed_result(key: str, label: str, detail: str) -> dict[str, Any]:
    return {
        "ok": False,
        "version": None,
        "certificate": None,
        "checks": [{"key": key, "label": label, "ok": False, "detail": detail[:400]}],
    }


async def _execute_test(adapter: Any) -> dict[str, Any]:
    try:
        return (await adapter.test_connection()).as_dict()
    except (ConnectorError, tls.TLSPinMismatch) as exc:
        return _failed_result("connection", "Connection", str(exc))
    finally:
        await adapter.aclose()


def build_draft_adapter(
    spec: vendors.VendorSpec, config: vendors.SyncOptions, credentials: BaseModel, **kw: Any
) -> Any:
    return spec.factory(config, credentials, kw)


async def test_draft(
    actor: Actor,
    spec: vendors.VendorSpec,
    config: vendors.SyncOptions,
    credentials: BaseModel,
) -> dict[str, Any]:
    """Test an unsaved configuration. Nothing is stored; secrets are used for this call only.

    The certificate is pinned first (no credentials sent), exactly as on save, and
    returned so the form can save the same pin it tested.
    """
    config = await trust_on_first_use(config)
    result = await _execute_test(build_draft_adapter(spec, config, credentials))
    result["pinned_sha256"] = getattr(config, "pinned_sha256", None)
    result["trusted_certificate"] = getattr(config, "trusted_certificate", None)
    await audit.record_now(
        category="integrations",
        action="connector.test_draft",
        outcome="success" if result["ok"] else "failure",
        actor=actor,
        details={
            "vendor": spec.vendor,
            "product": spec.product,
            "endpoint": getattr(config, "url", None) or getattr(config, "workspace_id", None),
            "account": vendors.credential_identity(credentials),
            "pinned_sha256": result["pinned_sha256"],
            "checks": [(x["key"], x["ok"]) for x in result["checks"]],
        },
    )
    return result


async def run_test(db: AsyncSession, actor: Actor, c: Connector) -> dict[str, Any]:
    try:
        adapter = build_adapter(c)
    except (ConnectorError, crypto.DecryptionError, ValueError) as exc:
        result = _failed_result("config", "Configuration", str(exc))
    else:
        result = await _execute_test(adapter)
    c.last_test_at = utcnow()
    c.last_test_result = result
    if result.get("version"):
        c.detected_version = result["version"]
    audit.record(
        db,
        category="integrations",
        action="connector.test",
        actor=actor,
        outcome="success" if result["ok"] else "failure",
        resource_type="connector",
        resource_id=c.id,
        details={"checks": [(x["key"], x["ok"]) for x in result["checks"]]},
    )
    await db.commit()
    return result


# --------------------------------------------------------------------------- #
# Sync
# --------------------------------------------------------------------------- #


def _trigger(a: CanonicalAlert) -> Trigger:
    cat = (
        a.category
        if a.category
        in {
            "authentication",
            "process_execution",
            "network",
            "malware",
            "lateral_movement",
            "data_access",
            "vulnerability",
            "detection_rule",
            "application",
            "other",
        }
        else "other"
    )
    return Trigger(
        kind="security_alert",
        category=cat,  # type: ignore[arg-type]
        source_severity=a.severity,  # type: ignore[arg-type]
        signals=[s for s in a.signals if s in SIGNALS],  # type: ignore[misc]
        title=a.title[:300],
        source=a.source_vendor,
        source_ref=a.source_ref[:256],
        entities=[
            e
            for e in a.entities
            if e["type"] in {"user", "host", "ip", "domain", "url", "process", "file_hash", "cve"}
        ][:50],  # type: ignore[misc]
        mitre_techniques=a.mitre_techniques[:20],
    )


async def sync(
    db: AsyncSession,
    c: Connector,
    *,
    trigger: str = "schedule",
    adapter: SIEMConnector | None = None,
) -> ConnectorSyncJob:
    spec = spec_of(c)
    if spec.sync is not None:  # threat intel and other non-SIEM connectors
        return await spec.sync(db, c, trigger=trigger, adapter=adapter)  # type: ignore[no-any-return]
    return await sync_alerts(db, c, trigger=trigger, adapter=adapter)


async def sync_alerts(
    db: AsyncSession,
    c: Connector,
    *,
    trigger: str = "schedule",
    adapter: SIEMConnector | None = None,
) -> ConnectorSyncJob:
    """Alert ingestion: any adapter with fetch_page() + normalize() (SIEM, EDR, firewall)."""
    spec = spec_of(c)
    cfg = spec.config_model.model_validate(c.config)
    now = utcnow()
    job = ConnectorSyncJob(
        id=uuid.uuid4(),
        connector_id=c.id,
        status="running",
        trigger=trigger,
        cursor_before=dict(c.cursor or {}),
    )
    db.add(job)
    await db.commit()

    since_ms = int(
        c.cursor.get("max_ms")
        or (now - timedelta(hours=cfg.initial_lookback_hours)).timestamp() * 1000
    )
    start_ms = max(0, since_ms - OVERLAP_MS) if c.cursor.get("max_ms") else since_ms
    threshold = SEVERITY_RANK.get(cfg.orchestrate_min_severity, 99)
    max_ms = since_ms
    committed = dict.fromkeys(COUNTERS, 0)
    own_adapter = adapter is None
    from vexora.soc_operations.triage import service as triage

    patterns = await triage.active(db)
    from vexora.soc_operations.triage import prescore
    from vexora.soc_operations.triage.settings import load as triage_settings

    promote = (await triage_settings(db)).get("promote_prescore")
    pattern_hits: dict[uuid.UUID, int] = {}
    try:
        adapter = adapter or build_adapter(c)
        token: Any | None = None
        while job.pages < MAX_PAGES_PER_SYNC:
            page = await adapter.fetch_page(start_ms, token, PAGE_SIZE)
            job.pages += 1
            job.fetched += len(page.events)
            new_ids: list[uuid.UUID] = []
            normalized = [(ev, adapter.normalize(ev)) for ev in page.events]
            scores = await prescore.batch(
                db, [{k: v for k, v in n.__dict__.items() if k != "extra"} for _, n in normalized]
            )
            for (ev, a), (score, why) in zip(normalized, scores, strict=True):
                if ev.time_ms is not None:
                    max_ms = max(max_ms, int(ev.time_ms))
                values = {k: v for k, v in a.__dict__.items() if k != "extra"}
                if a.extra.get("timestamp_reliable") is False:
                    values["raw"] = {
                        **values["raw"],
                        "_vexora_note": "source timestamp missing/unparseable",
                    }
                # Triage pipeline, stage 1: known false / true positives (analyst memory).
                pat = triage.decide(patterns, values)
                fp = pat is not None and pat.verdict == "false_positive"
                tp = pat is not None and pat.verdict == "true_positive"
                if fp:
                    method = "fp_pattern"
                elif tp:
                    method = "tp_pattern"
                elif SEVERITY_RANK[a.severity] < threshold:
                    # stage 2b: a high pre-score sends a low-severity alert to AI triage anyway
                    method = "prescore" if promote and score >= promote else "below_threshold"
                else:
                    method = "orchestrated"
                extra: dict[str, Any] = {
                    "triage_method": method,
                    "prescore": score,
                    "prescore_reasons": why,
                }
                if pat is not None:
                    extra["triage_pattern_id"] = pat.id
                if fp:
                    extra |= {
                        "status": "false_positive",
                        "status_updated_at": utcnow(),
                        "status_reason": f"automatic: known false positive ({pat.name})",
                    }
                res = await db.execute(
                    insert(Alert)
                    .values(
                        id=uuid.uuid4(),
                        connector_id=c.id,
                        **({"status": "new"} | values | extra),
                    )
                    .on_conflict_do_nothing(constraint="uq_alerts_source_event")
                    .returning(Alert.id)
                )
                alert_id = res.scalar_one_or_none()
                if alert_id is None:
                    job.duplicates += 1
                    continue
                job.inserted += 1
                new_ids.append(alert_id)
                if pat is not None:
                    pattern_hits[pat.id] = pattern_hits.get(pat.id, 0) + 1
                if method in ("fp_pattern", "below_threshold"):
                    continue
                alert = await db.get(Alert, alert_id)
                assert alert is not None
                if job.runs_created >= cfg.max_runs_per_sync:
                    alert.orchestration_note = "not orchestrated: per-sync run limit reached"
                    alert.triage_method = "run_limit"
                    continue
                run, _ = await engine.create_run(
                    db,
                    _trigger(a),
                    trigger_type="event",
                    actor=SYSTEM,
                    idempotency_key=f"alert:{alert_id}",
                )
                alert.orchestration_run_id = run.id
                job.runs_created += 1
            # Correlation engine: register the entities of new alerts in the same transaction.
            await correlation.link_alerts(db, new_ids)
            for pid, n in pattern_hits.items():
                await db.execute(
                    sql_update(TriagePattern)
                    .where(TriagePattern.id == pid)
                    .values(hits=TriagePattern.hits + n, last_hit_at=utcnow())
                )
            pattern_hits.clear()
            await db.commit()
            committed = {k: getattr(job, k) for k in COUNTERS}
            if page.next_token is None:
                break
            token = page.next_token
        c.cursor = {**(c.cursor or {}), "max_ms": max_ms}
        c.last_success_at = utcnow()
        c.consecutive_failures = 0
        c.health = "healthy"
        c.last_error = None
        c.next_sync_at = utcnow() + timedelta(seconds=c.sync_interval_seconds)
        job.status = "succeeded"
        from vexora.threat_intelligence.vulnerabilities.service import maybe_import

        await maybe_import(db, c, adapter, cfg)
    except (ConnectorError, tls.TLSPinMismatch, crypto.DecryptionError) as exc:
        await _recover(db, c, job, committed)
        job.status, job.error = "failed", str(exc)[:1000]
        _failed(c, str(exc))
    except Exception as exc:  # unexpected: record, never crash the worker
        log.exception("connector sync crashed", extra={"connector": str(c.id)})
        await _recover(db, c, job, committed)
        job.status, job.error = "failed", f"internal error: {type(exc).__name__}"
        _failed(c, job.error)
    finally:
        if own_adapter and adapter is not None:
            await adapter.aclose()
    c.last_sync_at = utcnow()
    job.finished_at = utcnow()
    job.cursor_after = dict(c.cursor or {})
    db.add(job)
    db.add(c)
    await db.commit()
    return job


COUNTERS = ("pages", "fetched", "inserted", "duplicates", "runs_created")


async def _recover(
    db: AsyncSession, c: Connector, job: ConnectorSyncJob, counts: dict[str, int]
) -> None:
    """Roll back the failed page; keep counters of pages already committed."""
    await db.rollback()
    await db.refresh(c)
    await db.refresh(job)
    for k, v in counts.items():
        setattr(job, k, v)


def _failed(c: Connector, msg: str) -> None:
    c.consecutive_failures += 1
    c.health = "degraded" if c.consecutive_failures < 3 else "error"
    c.last_error = msg[:1000]
    backoff = min(
        timedelta(seconds=c.sync_interval_seconds * 2**c.consecutive_failures), MAX_BACKOFF
    )
    c.next_sync_at = utcnow() + backoff


async def claim_due(db: AsyncSession, limit: int = 3) -> list[uuid.UUID]:
    """Claim enabled, due connectors that have no sync running (any worker)."""
    now = utcnow()
    running = exists().where(
        and_(
            ConnectorSyncJob.connector_id == Connector.id,
            ConnectorSyncJob.status == "running",
            ConnectorSyncJob.started_at > now - timedelta(minutes=15),
        )
    )
    rows = (
        await db.scalars(
            select(Connector)
            .where(Connector.enabled.is_(True), Connector.next_sync_at <= now, ~running)
            .order_by(Connector.next_sync_at)
            .limit(limit)
            .with_for_update(skip_locked=True)
        )
    ).all()
    for c in rows:
        c.next_sync_at = now + timedelta(seconds=c.sync_interval_seconds)  # claim
    await db.commit()
    return [c.id for c in rows]


async def telemetry_available(db: AsyncSession) -> bool:
    """True when at least one enabled connector synced successfully recently."""
    cutoff = utcnow() - timedelta(minutes=30)
    return bool(
        await db.scalar(
            select(Connector.id)
            .where(
                Connector.kind == "siem",
                Connector.enabled.is_(True),
                Connector.health == "healthy",
                Connector.last_success_at >= cutoff,
            )
            .limit(1)
        )
    )


def validation_error(exc: Exception) -> ValidationFailed:
    return ValidationFailed(str(exc), code="invalid_connector_config")
