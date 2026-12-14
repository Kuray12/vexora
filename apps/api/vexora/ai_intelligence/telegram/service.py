"""Interactive Telegram bot: read-only SOC commands for linked VEXORA users.

* Polling only (``getUpdates`` from the worker): no inbound port, no webhook.
* Only private chats linked to a VEXORA user (one-time code, 10 minutes) are answered; every
  command runs with that user's current permissions and is audited. Groups are ignored.
* Read-only by design: status, alerts, incidents and /ask (the SOC agent, as that user).
  Approving or executing response actions is deliberately not possible from Telegram.
* The bot token is stored encrypted and never logged (errors report the exception type only).
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import re
import secrets
import time
import uuid
from collections import defaultdict, deque
from datetime import datetime, timedelta
from typing import Any

import httpx
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.core.security import crypto
from vexora.db.base import utcnow
from vexora.db.session import get_sessionmaker

log = logging.getLogger("vexora.telegram")

KEY = "telegram_bot"
PURPOSE = "telegram-bot"
CODE_TTL = timedelta(minutes=10)
MAX_TEXT = 3900
RATE = 15  # commands per chat per minute
API = "https://api.telegram.org"
HELP = (
    "VEXORA SOC bot (read-only)\n"
    "/status - alerts in the last 24 h and open incidents\n"
    "/alerts - latest unresolved high and critical alerts\n"
    "/incidents - open incidents\n"
    "/case INV-0012 - case detail with the AI verdict and analysis\n"
    "/incident INC-0003 - incident detail and summary\n"
    "/ask <question> - ask the SOC agent (runs as you, uses AI)\n"
    "/unlink - disconnect this chat\n"
    "Approvals and response actions are only possible in VEXORA itself."
)

_recent: dict[str, deque[float]] = defaultdict(deque)
_asks: set[asyncio.Task[None]] = set()
MAX_ASKS = 2


def code_hash(code: str) -> str:
    return hashlib.sha256(code.strip().upper().encode()).hexdigest()


def new_code() -> str:
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # no 0/O/1/I
    return "".join(secrets.choice(alphabet) for _ in range(8))


async def load(db: AsyncSession, *, lock: bool = False) -> Any:
    from vexora.core.settings.models import SystemSetting

    return await db.get(SystemSetting, KEY, with_for_update=lock)


async def unlink_user(db: AsyncSession, user_id: uuid.UUID) -> int:
    """Remove every chat linked to this user (the caller commits). Returns links removed."""
    row = await load(db, lock=True)
    if row is None:
        return 0
    cfg = dict(row.value or {})
    links = dict(cfg.get("links") or {})
    keep = {c: v for c, v in links.items() if v.get("user_id") != str(user_id)}
    if len(keep) != len(links):
        row.value = {**cfg, "links": keep}
    return len(links) - len(keep)


def _limited(chat: str) -> bool:
    now = time.monotonic()
    q = _recent[chat]
    while q and now - q[0] > 60:
        q.popleft()
    q.append(now)
    return len(q) > RATE


async def call(
    token: str,
    method: str,
    payload: dict[str, Any],
    *,
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    async with httpx.AsyncClient(timeout=20, transport=transport) as http:  # TLS verified
        r = await http.post(f"{API}/bot{token}/{method}", json=payload)
    body = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
    if r.status_code != 200 or not body.get("ok"):
        raise RuntimeError(
            f"Telegram {method}: HTTP {r.status_code} {body.get('description', '')}"[:200]
        )
    return body


async def _send(token: str, chat: str, msg: str, transport: Any = None) -> None:
    try:
        await call(
            token,
            "sendMessage",
            {"chat_id": chat, "text": msg[:MAX_TEXT], "disable_web_page_preview": True},
            transport=transport,
        )
    except Exception as exc:
        log.warning("telegram send failed", extra={"error": type(exc).__name__})


async def _user(db: AsyncSession, user_id: str) -> tuple[Any, frozenset[str]]:
    from vexora.core.identity.models import User
    from vexora.core.rbac.service import effective_permissions

    u = await db.get(User, uuid.UUID(user_id))
    if u is None or not u.is_active:
        return None, frozenset()
    return u, await effective_permissions(db, u.id)


async def _status(db: AsyncSession) -> str:
    from vexora.soc_operations.alerts.models import UNRESOLVED, Alert
    from vexora.soc_operations.incidents.models import Incident

    since = utcnow() - timedelta(hours=24)
    by_sev = dict(
        (
            await db.execute(
                select(Alert.severity, func.count())
                .where(Alert.ingested_at >= since)
                .group_by(Alert.severity)
            )
        ).all()
    )
    open_alerts = await db.scalar(
        select(func.count()).select_from(Alert).where(Alert.status.in_(UNRESOLVED))
    )
    open_inc = await db.scalar(
        select(func.count()).select_from(Incident).where(Incident.status != "closed")
    )
    sev = ", ".join(f"{s} {int(by_sev.get(s, 0))}" for s in ("critical", "high", "medium", "low"))
    return (
        f"Last 24 h: {sum(int(v) for v in by_sev.values())} alerts ({sev})\n"
        f"Unresolved alerts: {int(open_alerts or 0)}\nOpen incidents: {int(open_inc or 0)}"
    )


async def _alerts(db: AsyncSession) -> str:
    from vexora.soc_operations.alerts.models import UNRESOLVED, Alert

    rows = (
        await db.scalars(
            select(Alert)
            .where(Alert.status.in_(UNRESOLVED), Alert.severity.in_(["critical", "high"]))
            .order_by(Alert.event_time.desc())
            .limit(8)
        )
    ).all()
    if not rows:
        return "No unresolved high or critical alerts."
    return "\n".join(
        f"[{a.severity.upper()}] {a.title[:90]}"
        + (f" on {a.asset}" if a.asset else "")
        + f" ({a.event_time:%m-%d %H:%M} UTC)"
        for a in rows
    )


async def _incidents(db: AsyncSession) -> str:
    from vexora.soc_operations.incidents.models import Incident
    from vexora.soc_operations.incidents.service import ref

    rows = (
        await db.scalars(
            select(Incident)
            .where(Incident.status != "closed")
            .order_by(Incident.priority, Incident.created_at.desc())
            .limit(8)
        )
    ).all()
    if not rows:
        return "No open incidents."
    return "\n".join(f"{ref(i)} {i.priority} {i.status}: {i.title[:90]}" for i in rows)


def _number(arg: str) -> int | None:
    m = re.search(r"(\d{1,9})\s*$", arg.strip())
    return int(m.group(1)) if m else None


async def _case(db: AsyncSession, arg: str) -> str:
    from vexora.integrations.notify import service as notify
    from vexora.soc_operations.investigations.models import (
        Investigation,
        InvestigationAlert,
        InvestigationEntry,
    )
    from vexora.soc_operations.investigations.service import ref

    n = _number(arg)
    if n is None:
        return "Usage: /case INV-0012"
    inv = await db.scalar(select(Investigation).where(Investigation.number == n))
    if inv is None:
        return f"Case INV-{n:04d} not found."
    alerts = await db.scalar(
        select(func.count())
        .select_from(InvestigationAlert)
        .where(InvestigationAlert.investigation_id == inv.id)
    )
    latest = await db.scalar(
        select(InvestigationEntry)
        .where(
            InvestigationEntry.investigation_id == inv.id,
            InvestigationEntry.kind == "ai_analysis",
        )
        .order_by(InvestigationEntry.created_at.desc())
        .limit(1)
    )
    a = dict(latest.data or {}) if latest else {}
    by = {"ai": "AI, awaiting analyst confirmation", "analyst": "analyst"}.get(
        inv.verdict_source or ""
    )
    verdict = (inv.verdict or "none yet").replace("_", " ")
    ai_verdict = str(a.get("verdict") or a.get("assessment") or "")
    p = {
        "event_label": "Case",
        "title": f"{ref(inv)} {inv.title}",
        "severity": inv.severity,
        "path": f"/investigations/{inv.id}",
        "facts": [
            ["Status", inv.status.replace("_", " ")],
            ["Verdict", verdict + (f" (by {by})" if by and inv.verdict else "")],
            ["Linked alerts", str(int(alerts or 0))],
        ],
        "verdict": notify.VERDICT_LABEL.get(ai_verdict) if ai_verdict else None,
        "confidence": a.get("confidence"),
        "rationale": a.get("verdict_rationale"),
        "summary": a.get("summary"),
        "findings": notify.first_items(a.get("findings") or a.get("evidence")),
        "next_steps": notify.first_items(a.get("recommended_next_steps")),
    }
    if not latest:
        p["facts"].append(["AI analysis", "not run yet"])
    return notify.text_message(p, (await notify.settings(db))["public_url"])


async def _incident(db: AsyncSession, arg: str) -> str:
    from vexora.integrations.notify import service as notify
    from vexora.soc_operations.incidents.models import Incident
    from vexora.soc_operations.incidents.service import ref

    n = _number(arg)
    if n is None:
        return "Usage: /incident INC-0003"
    inc = await db.scalar(select(Incident).where(Incident.number == n))
    if inc is None:
        return f"Incident INC-{n:04d} not found."
    p = {
        "event_label": "Incident",
        "title": f"{ref(inc)} {inc.title}",
        "severity": inc.severity,
        "path": f"/incidents/{inc.id}",
        "facts": [
            ["Status", inc.status.replace("_", " ")],
            ["Priority", inc.priority],
            ["Category", inc.category.replace("_", " ")],
            ["Detected", f"{inc.detected_at:%Y-%m-%d %H:%M} UTC"],
        ],
        "summary": inc.summary,
    }
    return notify.text_message(p, (await notify.settings(db))["public_url"])


async def _ask(token: str, chat: str, user_id: str, question: str, transport: Any) -> None:
    import json

    from vexora.ai_intelligence.copilot import agent
    from vexora.ai_intelligence.copilot.models import CopilotConversation
    from vexora.api.context import Actor

    async with get_sessionmaker()() as db:
        u, perms = await _user(db, user_id)
        if u is None or "ai.execute" not in perms:
            await _send(token, chat, "Your VEXORA account cannot run the AI agent.", transport)
            return
        cid = uuid.uuid4()
        db.add(
            CopilotConversation(
                id=cid,
                user_id=u.id,
                title=f"Telegram · {question[:80]}",
                created_at=utcnow(),
                updated_at=utcnow(),
            )
        )
        await db.commit()
    actor = Actor(user_id=u.id, label=f"{u.email} (telegram)", permissions=perms)
    from vexora.ai_intelligence.llm.attribution import acting_for

    acting_for(u.id)
    answer, state = None, "failed"
    try:
        async with asyncio.timeout(300):
            async for chunk in agent.stream(actor, perms, cid, question, mode=None):
                ev = json.loads(chunk[6:])
                if ev["type"] == "answer":
                    answer = ev["message"]
                elif ev["type"] == "done":
                    state = ev["state"]
    except Exception:
        log.exception("telegram ask failed")
    content = ((answer or {}).get("content") or "").strip()
    await _send(
        token,
        chat,
        (content or "The agent did not produce an answer.")
        + f"\n\n({state}; full run with evidence in VEXORA → AI Copilot history)",
        transport,
    )


async def handle(
    db: AsyncSession, token: str, update: dict[str, Any], transport: Any = None
) -> str | None:
    """Process one update; returns the reply text (also sent), or None when ignored."""
    from vexora.api.context import Actor
    from vexora.core.audit import service as audit

    msg = update.get("message") or {}
    chat = msg.get("chat") or {}
    body = str(msg.get("text") or "").strip()
    if chat.get("type") != "private" or not body.startswith("/"):
        return None  # groups, channels and plain chatter are ignored
    chat_id = str(chat.get("id"))
    cmd, _, arg = body.partition(" ")
    cmd = cmd.split("@", 1)[0].lower()
    if _limited(chat_id):
        return None
    row = await load(db, lock=True)
    cfg = dict(row.value or {})
    links: dict[str, Any] = dict(cfg.get("links") or {})
    reply: str
    if cmd == "/link":
        codes = dict(cfg.get("codes") or {})
        hit = codes.pop(code_hash(arg), None) if arg.strip() else None
        if hit and datetime.fromisoformat(hit["expires"]) > utcnow():
            name = (msg.get("from") or {}).get("username") or ""
            links[chat_id] = {
                "user_id": hit["user_id"],
                "linked_at": utcnow().isoformat(),
                "telegram": str(name)[:64],
            }
            reply = "Linked. This chat now answers with your VEXORA permissions.\n\n" + HELP
        else:
            reply = (
                "That code is invalid or expired. "
                "Create a new one in VEXORA → Notifications → Telegram bot."
            )
        row.value = {**cfg, "codes": codes, "links": links}
        await db.commit()
        await _send(token, chat_id, reply, transport)
        return reply
    link = links.get(chat_id)
    if link is None:
        await db.commit()
        reply = (
            "This chat is not linked. In VEXORA open Integrations → Notifications → Telegram bot, "
            "create a link code and send /link <code> here."
        )
        await _send(token, chat_id, reply, transport)
        return reply
    if cmd == "/unlink":
        links.pop(chat_id, None)
        row.value = {**cfg, "links": links}
        await db.commit()
        reply = "Unlinked."
        await _send(token, chat_id, reply, transport)
        return reply
    await db.commit()  # release the row lock before running the command
    u, perms = await _user(db, link["user_id"])
    if u is None:
        reply = "The linked VEXORA account is disabled."
    elif cmd in ("/start", "/help"):
        reply = HELP
    elif cmd == "/status":
        reply = await _status(db) if "alerts.read" in perms else "You lack alerts.read."
    elif cmd == "/alerts":
        reply = await _alerts(db) if "alerts.read" in perms else "You lack alerts.read."
    elif cmd == "/incidents":
        reply = await _incidents(db) if "incidents.read" in perms else "You lack incidents.read."
    elif cmd == "/case":
        reply = (
            await _case(db, arg)
            if "investigation.read" in perms
            else "You lack investigation.read."
        )
    elif cmd == "/incident":
        reply = (
            await _incident(db, arg) if "incidents.read" in perms else "You lack incidents.read."
        )
    elif cmd == "/ask":
        if "ai.execute" not in perms:
            reply = "You lack ai.execute."
        elif len(arg.strip()) < 8:
            reply = "Usage: /ask <question>, e.g. /ask what happened on web01 in the last 24 hours?"
        elif len([t for t in _asks if not t.done()]) >= MAX_ASKS:
            reply = "The agent is busy with other Telegram questions; try again in a minute."
        else:
            t = asyncio.create_task(
                _ask(token, chat_id, link["user_id"], arg.strip()[:1000], transport)
            )
            _asks.add(t)
            t.add_done_callback(_asks.discard)
            reply = "Working on it; the answer follows here."
    else:
        reply = "Unknown command.\n\n" + HELP
    if u is not None:
        audit.record(
            db,
            category="ai",
            action="telegram.command",
            actor=Actor(user_id=u.id, label=f"{u.email} (telegram)", permissions=perms),
            resource_type="telegram_chat",
            resource_id=chat_id,
            details={"command": cmd, "argument": arg[:200] if cmd == "/ask" else None},
        )
        await db.commit()
    await _send(token, chat_id, reply, transport)
    return reply


async def tick(db: AsyncSession, *, transport: Any = None) -> int:
    """Worker hook: poll new messages (one worker at a time). Returns updates processed."""
    row = await load(db)
    cfg = (row.value or {}) if row else {}
    if not cfg.get("enabled") or not cfg.get("token_enc"):
        return 0
    if not await db.scalar(text("SELECT pg_try_advisory_xact_lock(735201978)")):
        await db.rollback()
        return 0
    token = crypto.decrypt(cfg["token_enc"], purpose=PURPOSE)
    offset = int(cfg.get("offset") or 0)
    try:
        body = await call(
            token,
            "getUpdates",
            {"offset": offset, "timeout": 0, "limit": 20, "allowed_updates": ["message"]},
            transport=transport,
        )
    except Exception as exc:
        await db.rollback()
        log.warning("telegram poll failed", extra={"error": type(exc).__name__})
        return 0
    updates = body.get("result") or []
    if not updates:
        await db.rollback()
        return 0
    row = await load(db, lock=True)  # store the new offset first: never answer twice
    row.value = {**(row.value or {}), "offset": max(int(u["update_id"]) for u in updates) + 1}
    await db.commit()
    for u in updates:
        try:
            await handle(db, token, u, transport)
        except Exception:
            log.exception("telegram update failed")
            await db.rollback()
    return len(updates)
