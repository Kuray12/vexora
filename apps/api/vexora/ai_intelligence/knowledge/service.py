"""Knowledge base: ingest (Markdown, text, PDF), chunk, search with PostgreSQL full-text search.

No embedding model is needed, so it works with any AI provider, a local one or none, and in
air-gapped installations. Documents can be limited to specific SOC agents.
"""

from __future__ import annotations

import asyncio
import hashlib
import io
import re
import uuid
from typing import Any

from sqlalchemy import delete, func, literal_column, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.ai_intelligence.knowledge.models import KnowledgeChunk, KnowledgeDoc
from vexora.api.errors import ValidationFailed
from vexora.db.base import utcnow

MAX_CHARS = 400_000
MAX_PDF_BYTES = 15_000_000
MAX_PDF_PAGES = 300
CHUNK = 1400
AGENT_KEYS = ("triage", "investigator", "responder", "intel", "hunter")
HEADING = re.compile(r"^(#{1,6})\s+(.+)$")


def pdf_text(data: bytes) -> str:
    """Text of a PDF (no OCR). Size and page limits protect against hostile files."""
    from pypdf import PdfReader

    if len(data) > MAX_PDF_BYTES:
        raise ValidationFailed("The PDF is larger than 15 MB.")
    reader = PdfReader(io.BytesIO(data))
    if len(reader.pages) > MAX_PDF_PAGES:
        raise ValidationFailed(f"The PDF has more than {MAX_PDF_PAGES} pages.")
    parts = [(p.extract_text() or "") for p in reader.pages]
    out = "\n\n".join(x.strip() for x in parts if x.strip())
    if not out.strip():
        raise ValidationFailed("No text found in the PDF (scanned image? OCR is not supported).")
    return out


def chunks(body: str) -> list[tuple[str | None, str]]:
    """Split by Markdown headings, then into ~CHUNK character pieces on paragraph boundaries."""
    sections: list[tuple[str | None, list[str]]] = [(None, [])]
    for line in body.splitlines():
        m = HEADING.match(line.strip())
        if m:
            sections.append((m.group(2).strip()[:300], []))
        else:
            sections[-1][1].append(line)
    out: list[tuple[str | None, str]] = []
    for head, lines in sections:
        paras = [p.strip() for p in "\n".join(lines).split("\n\n") if p.strip()]
        buf = ""
        for p in paras:
            if buf and len(buf) + len(p) > CHUNK:
                out.append((head, buf))
                buf = ""
            while len(p) > CHUNK:  # very long paragraph
                out.append((head, p[:CHUNK]))
                p = p[CHUNK - 200 :]
            buf = f"{buf}\n\n{p}" if buf else p
        if buf:
            out.append((head, buf))
    return [(h, t) for h, t in out if len(t) >= 20]


async def add(
    db: AsyncSession,
    *,
    title: str,
    body: str,
    source: str,
    filename: str | None,
    agents: list[str],
    tags: list[str],
    user_id: uuid.UUID | None,
) -> KnowledgeDoc:
    body = body.replace("\x00", "").strip()
    if len(body) < 40:
        raise ValidationFailed("The document has too little text.")
    if len(body) > MAX_CHARS:
        raise ValidationFailed(f"The document is longer than {MAX_CHARS:,} characters; split it.")
    bad = sorted(set(agents) - set(AGENT_KEYS))
    if bad:
        raise ValidationFailed("Unknown agents", details={"problems": bad})
    digest = hashlib.sha256(body.encode()).hexdigest()
    if await db.scalar(select(KnowledgeDoc.id).where(KnowledgeDoc.sha256 == digest)):
        raise ValidationFailed("This document is already in the knowledge base.")
    doc = KnowledgeDoc(
        id=uuid.uuid4(),
        title=title.strip()[:200],
        source=source,
        filename=filename,
        agents=sorted(set(agents)),
        tags=[t.strip()[:40] for t in tags if t.strip()][:12],
        chars=len(body),
        sha256=digest,
        created_by_id=user_id,
        created_at=utcnow(),
        updated_at=utcnow(),
    )
    db.add(doc)
    await db.flush()  # the document row first: chunks reference it
    for i, (head, piece) in enumerate(chunks(body)):
        db.add(KnowledgeChunk(id=uuid.uuid4(), doc_id=doc.id, seq=i, heading=head, text=piece))
    return doc


async def search(
    db: AsyncSession, query: str, agent: str | None = None, limit: int = 5
) -> list[dict[str, Any]]:
    """Best-matching passages of enabled documents visible to the agent.

    Each word becomes its own plainto_tsquery (no query syntax is passed through) and the
    words are OR-ed; ts_rank_cd puts passages matching more of them first.
    """
    words = list(dict.fromkeys(w.lower() for w in re.findall(r"[\w@.-]{3,}", query)))[:20]
    if not words:
        return []
    tsq = None
    for w in words:
        part = func.plainto_tsquery(literal_column("'simple'"), w)
        tsq = part if tsq is None else tsq.op("||")(part)
    rank = func.ts_rank_cd(KnowledgeChunk.tsv, tsq).label("rank")
    stmt = (
        select(KnowledgeChunk, KnowledgeDoc.title, KnowledgeDoc.id, rank)
        .join(KnowledgeDoc, KnowledgeDoc.id == KnowledgeChunk.doc_id)
        .where(KnowledgeDoc.enabled.is_(True), KnowledgeChunk.tsv.op("@@")(tsq))
        .order_by(rank.desc())
        .limit(limit)
    )
    if agent:
        stmt = stmt.where(
            or_(
                func.jsonb_array_length(KnowledgeDoc.agents) == 0,
                KnowledgeDoc.agents.contains([agent]),
            )
        )
    rows = (await db.execute(stmt)).all()
    return [
        {
            "document": title,
            "document_id": str(did),
            "section": c.heading,
            "passage": c.text[:1600],
            "score": round(float(r), 4),
        }
        for c, title, did, r in rows
    ]


async def mark_used(db: AsyncSession, doc_ids: list[str]) -> None:
    if doc_ids:
        await db.execute(
            KnowledgeDoc.__table__.update()
            .where(KnowledgeDoc.id.in_([uuid.UUID(d) for d in set(doc_ids)]))
            .values(last_used_at=utcnow())
        )


async def remove(db: AsyncSession, doc_id: uuid.UUID) -> None:
    await db.execute(delete(KnowledgeDoc).where(KnowledgeDoc.id == doc_id))


async def read_pdf(data: bytes) -> str:
    return await asyncio.wait_for(asyncio.to_thread(pdf_text, data), timeout=60)


# The permission that reads knowledge-base passages, on the REST API (GET /knowledge,
# /knowledge/search) and through the copilot's kb.search tool alike.
KB_READ = "ai.read"


def tool(agent: str | None = None) -> Any:
    """The read-only kb.search tool, scoped to what one agent may read."""
    from vexora.ai_intelligence.skills import tools as sk

    async def run(ctx: Any, query: str = "") -> dict[str, Any]:
        hits = await search(ctx.db, query, agent=agent)
        await mark_used(ctx.db, [h["document_id"] for h in hits])
        await ctx.db.commit()
        return {
            "query": query,
            "passages": hits,
            "documents": len({h["document_id"] for h in hits}),
        }

    return sk.Tool(
        "kb.search",
        "Knowledge base",
        "Search the organisation's own SOPs, runbooks and notes (internal knowledge base).",
        KB_READ,
        {"query": "Words to look for (e.g. 'ransomware escalation contacts')"},
        run,
    )


async def has_docs(db: AsyncSession, agent: str | None) -> bool:
    stmt = select(func.count()).select_from(KnowledgeDoc).where(KnowledgeDoc.enabled.is_(True))
    if agent:
        stmt = stmt.where(
            or_(
                func.jsonb_array_length(KnowledgeDoc.agents) == 0,
                KnowledgeDoc.agents.contains([agent]),
            )
        )
    return bool(await db.scalar(stmt))
