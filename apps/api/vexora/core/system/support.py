"""Support bundle: what Clarus-IT needs to diagnose a problem without access to the client.

The administrator downloads a ZIP and sends it to support. It contains versions, health,
configuration *shapes* and recent failures. It never contains secrets, credentials,
alert contents, evidence or personal data beyond account counts. ``redact()`` removes
anything that looks like a secret even if a value slipped into an error message.
"""

from __future__ import annotations

import io
import json
import platform
import re
import zipfile
from datetime import timedelta
from typing import Any

from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

import vexora
from vexora.db.base import utcnow

SECRETISH = re.compile(
    r"(?i)(password|passwd|secret|token|api[_-]?key|authorization|bearer|cookie)"
    r"([\"'\s:=]+)([^\s\"',;]+)"
)
README = """VEXORA support bundle

Versions, health, configuration shapes and recent failures.
No secrets, credentials, alert contents or evidence are included;
values that look like secrets are redacted.
Review vexora-support.json before sending it.
"""
URL_CREDS = re.compile(r"(?i)([a-z][a-z0-9+.-]*://)[^/@\s:]+:[^/@\s]+@")


def redact(text_: str) -> str:
    t = URL_CREDS.sub(r"\1***:***@", text_)
    return SECRETISH.sub(lambda m: f"{m.group(1)}{m.group(2)}***", t)


# Free-text errors from connectors and syncs can quote vendor responses: tokens, session ids,
# signed URLs or e-mail addresses that do not follow a "token=" style keyword. They are
# reduced to what support needs (the kind of failure, host, status code), never their payload.
ERROR_MAX = 240
URL_TAIL = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://[^/\s?#\"']+)[^\s\"']*")
OPAQUE = re.compile(r"[A-Za-z0-9+/_=.~-]{20,}")
EMAIL = re.compile(r"[\w.+-]+@[\w-]+(\.[\w-]+)+")
QUOTED = re.compile(r"(\{.*\}|\[[^\]]{30,}\]|\"[^\"]{40,}\"|'[^']{40,}')", re.S)


def _opaque(m: re.Match[str]) -> str:
    v = m.group(0)
    if re.fullmatch(r"[A-Za-z]+(\.[A-Za-z]+)*", v) or re.fullmatch(r"[\d.]+", v):
        return v  # plain words / dotted names / version numbers stay readable
    return "***"


def scrub_error(value: Any) -> str | None:
    """Error text for the bundle: URL paths/queries, JSON bodies, long quoted strings,
    e-mail addresses and opaque token-like runs removed, then the keyword redaction."""
    if value is None:
        return None
    t = str(value)
    t = URL_TAIL.sub(r"\1/...", t)
    t = QUOTED.sub("<payload removed>", t)
    t = EMAIL.sub("<email>", t)
    t = OPAQUE.sub(_opaque, t)
    t = redact(t)
    return t if len(t) <= ERROR_MAX else t[:ERROR_MAX] + "..."


async def _sections(db: AsyncSession) -> dict[str, Any]:
    from vexora.ai_intelligence.llm.models import AIInvocation
    from vexora.ai_intelligence.orchestration.models import (
        OrchestrationStep,
        WorkerHeartbeat,
    )
    from vexora.core.audit import chain
    from vexora.core.settings import service as settings
    from vexora.core.system import updates
    from vexora.integrations.connectors.models import Connector, ConnectorSyncJob

    now = utcnow()
    since = now - timedelta(days=3)
    conns = (await db.scalars(select(Connector).order_by(Connector.kind, Connector.name))).all()
    jobs = (
        await db.execute(
            select(Connector.name, ConnectorSyncJob.started_at, ConnectorSyncJob.error)
            .join(Connector, Connector.id == ConnectorSyncJob.connector_id)
            .where(ConnectorSyncJob.status == "failed", ConnectorSyncJob.started_at >= since)
            .order_by(ConnectorSyncJob.started_at.desc())
            .limit(50)
        )
    ).all()
    steps = (
        await db.execute(
            select(OrchestrationStep.agent_key, OrchestrationStep.status, func.count())
            .where(OrchestrationStep.finished_at >= since)
            .group_by(OrchestrationStep.agent_key, OrchestrationStep.status)
        )
    ).all()
    ai = (
        await db.execute(
            select(AIInvocation.status, func.count())
            .where(AIInvocation.created_at >= since)
            .group_by(AIInvocation.status)
        )
    ).all()
    from vexora.ai_intelligence.llm.gateway import active_provider

    provider = await active_provider(db)
    workers = (await db.scalars(select(WorkerHeartbeat))).all()
    alembic = await db.scalar(text("SELECT version_num FROM alembic_version"))
    cfg = await settings.load(db)
    return {
        "platform": {
            "version": vexora.__version__,
            "python": platform.python_version(),
            "os": platform.platform(),
            "schema_revision": alembic,
            "generated_at": now.isoformat(),
        },
        "settings": {
            "security": cfg.security.model_dump(),
            "retention": cfg.retention.model_dump(),
            "updates": cfg.updates.model_dump(),
        },
        "updates": {k: v for k, v in (await updates.status(db)).items() if k != "trusted_keys"},
        "audit_chain": await chain.verify(db),
        "workers": [
            {
                "id": w.worker_id,
                "version": w.version,
                "last_seen": w.last_seen_at.isoformat(),
                "active": w.active_steps,
            }
            for w in workers
        ],
        "connectors": [
            {
                "kind": c.kind,
                "vendor": c.vendor,
                "product": c.product,
                "enabled": c.enabled,
                "health": c.health,
                "consecutive_failures": c.consecutive_failures,
                "last_success_at": c.last_success_at.isoformat() if c.last_success_at else None,
                "last_error": scrub_error(c.last_error),
                "detected_version": c.detected_version,
            }
            for c in conns
        ],
        "failed_syncs_3d": [
            {"connector": n, "at": t.isoformat(), "error": scrub_error(e)} for n, t, e in jobs
        ],
        "agent_steps_3d": [{"agent": a, "status": s, "count": int(n)} for a, s, n in steps],
        "ai": {
            "provider": None
            if provider is None
            else {
                "kind": provider.kind,
                "model": provider.model,
                "validated": bool((provider.last_test_result or {}).get("ok")),
            },
            "invocations_3d": {s: int(n) for s, n in ai},
        },
    }


async def build(db: AsyncSession) -> bytes:
    data = await _sections(db)
    body = redact(json.dumps(data, indent=2, default=str))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("vexora-support.json", body)
        z.writestr("README.txt", README)
    return buf.getvalue()
