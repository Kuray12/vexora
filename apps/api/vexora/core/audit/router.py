from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.api.pagination import Page, PageParams, page_params
from vexora.core.audit import service
from vexora.core.audit.models import AuditLog
from vexora.core.identity.deps import AuthContext, require_permission
from vexora.db.session import get_db

router = APIRouter(prefix="/audit", tags=["audit"])


class AuditOut(BaseModel):
    id: uuid.UUID
    occurred_at: datetime
    category: str
    action: str
    outcome: str
    actor_user_id: uuid.UUID | None
    actor_label: str | None
    actor_ip: str | None
    user_agent: str | None
    request_id: str | None
    resource_type: str | None
    resource_id: str | None
    details: dict[str, Any]


def audit_out(a: AuditLog) -> AuditOut:
    return AuditOut(
        id=a.id,
        occurred_at=a.occurred_at,
        category=a.category,
        action=a.action,
        outcome=a.outcome,
        actor_user_id=a.actor_user_id,
        actor_label=a.actor_label,
        actor_ip=str(a.actor_ip) if a.actor_ip else None,
        user_agent=a.user_agent,
        request_id=a.request_id,
        resource_type=a.resource_type,
        resource_id=a.resource_id,
        details=a.details,
    )


@router.get("/chain")
async def verify_chain(
    db: Annotated[AsyncSession, Depends(get_db)],
    _: AuthContext = Depends(require_permission("audit.read")),
) -> dict[str, Any]:
    """Recompute the audit hash chain: detects edited, inserted or removed entries."""
    from vexora.core.audit import chain

    return await chain.verify(db)


@router.get("/logs", response_model=Page[AuditOut])
async def list_audit_logs(
    db: Annotated[AsyncSession, Depends(get_db)],
    _: AuthContext = Depends(require_permission("audit.read")),
    pg: PageParams = Depends(page_params),
    category: Annotated[str | None, Query(max_length=32)] = None,
    action: Annotated[str | None, Query(max_length=64)] = None,
    outcome: Annotated[str | None, Query(max_length=16)] = None,
    actor_user_id: uuid.UUID | None = None,
    resource_type: Annotated[str | None, Query(max_length=64)] = None,
    resource_id: Annotated[str | None, Query(max_length=128)] = None,
    since: datetime | None = None,
    until: datetime | None = None,
    q: Annotated[str | None, Query(max_length=100)] = None,
) -> Page[AuditOut]:
    stmt = service.query(
        category=category,
        action=action,
        outcome=outcome,
        actor_user_id=actor_user_id,
        resource_type=resource_type,
        resource_id=resource_id,
        since=since,
        until=until,
        search=q,
    )
    total = await service.count(db, stmt)
    rows = (
        await db.scalars(
            stmt.order_by(AuditLog.occurred_at.desc(), AuditLog.id)
            .offset(pg.offset)
            .limit(pg.page_size)
        )
    ).all()
    return Page(
        items=[audit_out(r) for r in rows], total=total, page=pg.page, page_size=pg.page_size
    )
