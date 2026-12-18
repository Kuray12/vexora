"""Knowledge base API (SOPs, runbooks, notes for the SOC agents)."""

from __future__ import annotations

import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, File, Form, Query, UploadFile, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.ai_intelligence.knowledge import service
from vexora.ai_intelligence.knowledge.models import KnowledgeChunk, KnowledgeDoc
from vexora.api.errors import NotFound, ValidationFailed
from vexora.core.audit import service as audit
from vexora.core.identity.deps import AuthContext, require_any_permission, require_permission
from vexora.db.base import utcnow
from vexora.db.session import get_db

router = APIRouter(prefix="/knowledge", tags=["knowledge"])
DB = Annotated[AsyncSession, Depends(get_db)]
READ = require_permission(service.KB_READ)
MANAGE = require_any_permission("ai.settings", "ai.manage")
MAX_UPLOAD = 15_000_000


def _out(d: KnowledgeDoc, chunks: int = 0) -> dict[str, Any]:
    return {
        "id": str(d.id),
        "title": d.title,
        "source": d.source,
        "filename": d.filename,
        "agents": d.agents,
        "tags": d.tags,
        "enabled": d.enabled,
        "chars": d.chars,
        "chunks": chunks,
        "created_at": d.created_at,
        "updated_at": d.updated_at,
        "last_used_at": d.last_used_at,
    }


def _split(v: str) -> list[str]:
    return [x.strip() for x in (v or "").replace(";", ",").split(",") if x.strip()]


@router.get("")
async def list_docs(
    db: DB,
    auth: AuthContext = Depends(READ),
    agent: str | None = Query(None, pattern="^(triage|investigator|responder|intel|hunter)$"),
) -> list[dict[str, Any]]:
    """All documents, or those one agent searches (its own and the shared ones)."""
    counts = dict(
        (
            await db.execute(
                select(KnowledgeChunk.doc_id, func.count()).group_by(KnowledgeChunk.doc_id)
            )
        ).all()
    )
    stmt = select(KnowledgeDoc).order_by(KnowledgeDoc.created_at.desc())
    if agent:
        stmt = stmt.where(
            or_(
                func.jsonb_array_length(KnowledgeDoc.agents) == 0,
                KnowledgeDoc.agents.contains([agent]),
            )
        )
    rows = (await db.scalars(stmt)).all()
    return [_out(d, int(counts.get(d.id, 0))) for d in rows]


@router.post("", status_code=status.HTTP_201_CREATED)
async def add_doc(
    db: DB,
    auth: AuthContext = Depends(MANAGE),
    title: str = Form(min_length=3, max_length=200),
    text: str | None = Form(default=None, max_length=service.MAX_CHARS),
    agents: str = Form(default=""),
    tags: str = Form(default=""),
    file: UploadFile | None = File(default=None),
) -> dict[str, Any]:
    """Paste text, or upload a .md / .txt / .pdf file (PDF: text layer only, no OCR)."""
    if file is not None:
        data = await file.read(MAX_UPLOAD + 1)
        if len(data) > MAX_UPLOAD:
            raise ValidationFailed("The file is larger than 15 MB.")
        name = (file.filename or "upload")[:255]
        low = name.lower()
        if low.endswith(".pdf"):
            body, source = await service.read_pdf(data), "pdf"
        elif low.endswith((".md", ".markdown", ".txt")):
            body = data.decode("utf-8", errors="replace")
            source = "txt" if low.endswith(".txt") else "md"
        else:
            raise ValidationFailed("Upload a .md, .txt or .pdf file.")
    elif text:
        body, source, name = text, "paste", None
    else:
        raise ValidationFailed("Paste the text or upload a file.")
    doc = await service.add(
        db,
        title=title,
        body=body,
        source=source,
        filename=name,
        agents=_split(agents),
        tags=_split(tags),
        user_id=auth.actor.user_id,
    )
    audit.record(
        db,
        category="ai",
        action="knowledge.add",
        actor=auth.actor,
        resource_type="knowledge_doc",
        resource_id=doc.id,
        details={"title": doc.title, "source": source, "chars": doc.chars, "agents": doc.agents},
    )
    await db.commit()
    n = await db.scalar(select(func.count()).where(KnowledgeChunk.doc_id == doc.id))
    return _out(doc, int(n or 0))


class DocPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str | None = Field(default=None, min_length=3, max_length=200)
    agents: list[str] | None = Field(default=None, max_length=5)
    tags: list[str] | None = Field(default=None, max_length=12)
    enabled: bool | None = None


@router.patch("/{doc_id}")
async def update_doc(
    doc_id: uuid.UUID, body: DocPatch, db: DB, auth: AuthContext = Depends(MANAGE)
) -> dict[str, Any]:
    d = await db.get(KnowledgeDoc, doc_id)
    if d is None:
        raise NotFound("Document not found")
    if body.agents is not None:
        bad = sorted(set(body.agents) - set(service.AGENT_KEYS))
        if bad:
            raise ValidationFailed("Unknown agents", details={"problems": bad})
        d.agents = sorted(set(body.agents))
    if body.title is not None:
        d.title = body.title.strip()
    if body.tags is not None:
        d.tags = [t.strip()[:40] for t in body.tags if t.strip()]
    if body.enabled is not None:
        d.enabled = body.enabled
    d.updated_at = utcnow()
    audit.record(
        db,
        category="ai",
        action="knowledge.update",
        actor=auth.actor,
        resource_type="knowledge_doc",
        resource_id=d.id,
        details=body.model_dump(exclude_none=True),
    )
    await db.commit()
    return _out(d)


@router.delete("/{doc_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_doc(doc_id: uuid.UUID, db: DB, auth: AuthContext = Depends(MANAGE)) -> None:
    d = await db.get(KnowledgeDoc, doc_id)
    if d is None:
        raise NotFound("Document not found")
    audit.record(
        db,
        category="ai",
        action="knowledge.delete",
        actor=auth.actor,
        resource_type="knowledge_doc",
        resource_id=d.id,
        details={"title": d.title},
    )
    await service.remove(db, doc_id)
    await db.commit()


@router.get("/search")
async def search(
    db: DB,
    auth: AuthContext = Depends(READ),
    q: str = Query(min_length=2, max_length=500),
    agent: str | None = Query(None, pattern="^(triage|investigator|responder|intel|hunter)$"),
) -> list[dict[str, Any]]:
    """Try a query the way an agent would see it (read only)."""
    return await service.search(db, q, agent=agent, limit=8)
