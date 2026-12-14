"""Data access for blocklist feeds (entries, credentials, pull statistics)."""

from __future__ import annotations

import uuid
from collections.abc import Sequence

from sqlalchemy import delete, func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.automation.response.feed.models import BlocklistEntry, BlocklistFeed
from vexora.core.security.tokens import hash_token, new_token
from vexora.db.base import utcnow

MAX_ENTRIES = 10_000


class FeedFullError(Exception):
    """The connector's feed already holds ``MAX_ENTRIES`` addresses."""


# ----------------------------------------------------------------------------- entries


async def values(db: AsyncSession, connector_id: uuid.UUID) -> Sequence[str]:
    """Addresses of the feed, oldest first (the order firewalls receive them)."""
    return (
        await db.scalars(
            select(BlocklistEntry.value)
            .where(BlocklistEntry.connector_id == connector_id)
            .order_by(BlocklistEntry.created_at)
        )
    ).all()


async def recent_entries(
    db: AsyncSession, connector_id: uuid.UUID, limit: int = 200
) -> Sequence[BlocklistEntry]:
    return (
        await db.scalars(
            select(BlocklistEntry)
            .where(BlocklistEntry.connector_id == connector_id)
            .order_by(BlocklistEntry.created_at.desc())
            .limit(limit)
        )
    ).all()


async def add_entry(db: AsyncSession, connector_id: uuid.UUID, value: str) -> None:
    """Publish ``value``; idempotent. Raises :class:`FeedFullError` at the size limit."""
    count = await db.scalar(
        select(func.count())
        .select_from(BlocklistEntry)
        .where(BlocklistEntry.connector_id == connector_id)
    )
    if (count or 0) >= MAX_ENTRIES:
        raise FeedFullError(f"the blocklist feed is full ({MAX_ENTRIES} entries)")
    await db.execute(
        pg_insert(BlocklistEntry)
        .values(id=uuid.uuid4(), connector_id=connector_id, value=value)
        .on_conflict_do_nothing(constraint="uq_blocklist_entries_value")
    )


async def remove_entry(db: AsyncSession, connector_id: uuid.UUID, value: str) -> None:
    """Withdraw ``value``; idempotent."""
    await db.execute(
        delete(BlocklistEntry).where(
            BlocklistEntry.connector_id == connector_id, BlocklistEntry.value == value
        )
    )


# ----------------------------------------------------------------------------- credentials


async def state(
    db: AsyncSession, connector_id: uuid.UUID, *, for_update: bool = False
) -> BlocklistFeed | None:
    return await db.get(BlocklistFeed, connector_id, with_for_update=for_update)


async def rotate_token(db: AsyncSession, connector_id: uuid.UUID) -> tuple[str, bool]:
    """Issue a new feed password. Returns ``(password, replaced_an_existing_one)``.

    Only the hash is stored; the previous password stops working when the caller commits.
    """
    feed = await state(db, connector_id, for_update=True)
    replaced = bool(feed and feed.token_sha256)
    if feed is None:
        feed = BlocklistFeed(connector_id=connector_id, pulls=0)
        db.add(feed)
    token = new_token()
    feed.token_sha256, feed.token_created_at = hash_token(token), utcnow()
    return token, replaced


def record_pull(feed: BlocklistFeed, client_ip: str | None) -> None:
    feed.last_pull_at = utcnow()
    feed.last_pull_ip = client_ip
    feed.pulls += 1
