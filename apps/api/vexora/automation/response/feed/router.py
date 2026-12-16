"""The feed pulled by firewalls, and the endpoints that manage it."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.api.context import client_ip
from vexora.api.errors import NotFound, ValidationFailed
from vexora.automation.response.capabilities import canonical_ip_str, in_networks
from vexora.automation.response.feed import repository as repo
from vexora.automation.response.feed.auth import USERNAME, challenge, presented_password
from vexora.core.audit import service as audit
from vexora.core.identity.deps import AuthContext, require_permission
from vexora.core.security.tokens import tokens_match
from vexora.db.session import get_db
from vexora.integrations.connectors.models import Connector
from vexora.integrations.notify import service as notify

router = APIRouter(tags=["blocklist feed"])
DB = Annotated[AsyncSession, Depends(get_db)]

PULLS_PER_MINUTE = 60  # per source address
FEED_MODES = ("feed", "none")


# ----------------------------------------------------------------------------- schemas


class FeedEntryOut(BaseModel):
    value: str
    added_at: datetime


class FeedInfoOut(BaseModel):
    enabled: bool
    url: str
    username: str
    has_token: bool
    token_created_at: datetime | None
    last_pull_at: datetime | None
    last_pull_ip: str | None
    pulls: int
    entries: list[FeedEntryOut]


class FeedCredentialsOut(BaseModel):
    url: str
    username: str
    token: str  # shown once


# ----------------------------------------------------------------------------- helpers


def _response_mode(c: Connector) -> str | None:
    return (c.config or {}).get("response_mode")


async def _feed_url(db: AsyncSession, request: Request, connector_id: uuid.UUID) -> str:
    """Absolute URL, from the configured public URL when set (what the firewall can reach)."""
    base = str((await notify.settings(db)).get("public_url") or "").rstrip("/")
    base = base or str(request.base_url).rstrip("/")
    return f"{base}/api/v1/feeds/{connector_id}/blocklist.txt"


async def _feed_connector(db: AsyncSession, connector_id: uuid.UUID) -> Connector:
    c = await db.get(Connector, connector_id)
    if c is None:
        raise NotFound("Connector not found.")
    if _response_mode(c) not in FEED_MODES:
        raise ValidationFailed("This connector does not use a blocklist feed.", code="no_feed")
    return c


# ----------------------------------------------------------------------------- feed (firewalls)


@router.get("/feeds/{connector_id}/blocklist.txt", include_in_schema=False)
async def pull_feed(connector_id: uuid.UUID, request: Request, db: DB) -> Response:
    """Plain-text list, one address per line. Every refusal gets the same 401."""
    ip = client_ip(request)
    limiter = request.app.state.rate_limiter
    c = await db.get(Connector, connector_id)
    feed = await repo.state(db, connector_id)
    authorised = tokens_match(presented_password(request), feed.token_sha256 if feed else None)
    if not (authorised and feed and c and c.enabled and _response_mode(c) == "feed"):
        # Failed pulls are limited per client IP (token guessing). Behind a proxy that is not
        # trusted every caller shares one IP, so this bucket must never gate valid pulls.
        if not await limiter.hit(f"feed:fail:{ip or 'unknown'}", PULLS_PER_MINUTE, 60):
            return Response("too many requests\n", status_code=429, media_type="text/plain")
        return challenge()
    # Valid pulls are limited per feed, so an anonymous flood cannot lock the firewall out.
    if not await limiter.hit(f"feed:ok:{connector_id}", PULLS_PER_MINUTE, 60):
        return Response("too many requests\n", status_code=429, media_type="text/plain")

    # Entries are served as canonical addresses (a legacy ::ffff:a.b.c.d row as a.b.c.d), never
    # one inside the connector's 'never block' ranges, and each address once.
    protected = (c.config or {}).get("protected_networks")
    served = dict.fromkeys(canonical_ip_str(v) for v in await repo.values(db, connector_id))
    body = "".join(f"{v}\n" for v in served if not in_networks(v, protected))
    repo.record_pull(feed, ip)
    await db.commit()
    return Response(body, media_type="text/plain", headers={"Cache-Control": "no-store"})


# ----------------------------------------------------------------------------- management


@router.get("/integrations/connectors/{connector_id}/feed", response_model=FeedInfoOut)
async def feed_info(
    connector_id: uuid.UUID,
    request: Request,
    db: DB,
    _: AuthContext = Depends(require_permission("integrations.read")),
) -> FeedInfoOut:
    c = await _feed_connector(db, connector_id)
    feed = await repo.state(db, c.id)
    return FeedInfoOut(
        enabled=_response_mode(c) == "feed",
        url=await _feed_url(db, request, c.id),
        username=USERNAME,
        has_token=bool(feed and feed.token_sha256),
        token_created_at=feed.token_created_at if feed else None,
        last_pull_at=feed.last_pull_at if feed else None,
        last_pull_ip=str(feed.last_pull_ip) if feed and feed.last_pull_ip else None,
        pulls=feed.pulls if feed else 0,
        entries=[
            FeedEntryOut(value=e.value, added_at=e.created_at)
            for e in await repo.recent_entries(db, c.id)
        ],
    )


@router.post(
    "/integrations/connectors/{connector_id}/feed-token", response_model=FeedCredentialsOut
)
async def rotate_feed_token(
    connector_id: uuid.UUID,
    request: Request,
    db: DB,
    auth: AuthContext = Depends(require_permission("integrations.update")),
) -> FeedCredentialsOut:
    """New feed password (shown once); the previous one stops working immediately."""
    c = await _feed_connector(db, connector_id)
    token, replaced = await repo.rotate_token(db, c.id)
    audit.record(
        db,
        category="integrations",
        action="connector.feed_token",
        actor=auth.actor,
        resource_type="connector",
        resource_id=c.id,
        details={"replaced": replaced},
    )
    await db.commit()
    return FeedCredentialsOut(
        url=await _feed_url(db, request, c.id), username=USERNAME, token=token
    )
