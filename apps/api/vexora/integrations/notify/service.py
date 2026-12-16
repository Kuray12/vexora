"""Notifications: Telegram, Email, Slack and Discord, with per-channel rules.

Events (``EVENTS``) are turned into one self-contained payload (title, severity, facts, AI
verdict, summary, findings, next steps, link) and queued per matching channel; the worker
delivers the queue with retries, so ingest and the orchestrator never wait on a webhook.

Safety: secrets (webhook URLs, SMTP password) are stored encrypted; webhooks are only accepted
on the vendors' own hosts (no free-form URLs, so no requests to internal hosts); e-mail always
uses TLS; the Telegram bot token is the one configured for the interactive bot.
"""

from __future__ import annotations

import asyncio
import html
import logging
import re
import smtplib
import ssl
import uuid
from datetime import timedelta
from email.message import EmailMessage
from typing import Any

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.core.security import crypto, netguard
from vexora.db.base import utcnow

log = logging.getLogger("vexora.notify")

PURPOSE = "notification-channel"
SETTINGS_KEY = "notification_settings"
KINDS = ("telegram", "email", "slack", "discord")
EVENTS = {
    "alert_triaged": "Alert triaged by AI",
    "case_verdict": "Case verdict (AI or analyst)",
    "incident_opened": "Incident opened",
    "brand_lookalike": "Brand lookalike domain",
    "sla_breach": "SLA at risk or breached",
}
SEV_ORDER = ["informational", "low", "medium", "high", "critical"]
SEV_COLOR = {
    "critical": 0xC81E1E,
    "high": 0xC2540A,
    "medium": 0xB7791F,
    "low": 0x2F855A,
    "informational": 0x64748B,
}
SEV_EMOJI = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢", "informational": "⚪"}
VERDICT_LABEL = {
    "true_positive": "True positive",
    "false_positive": "False positive",
    "benign": "Benign",
    "inconclusive": "Inconclusive",
    "likely_malicious": "Likely malicious",
    "suspicious": "Suspicious",
    "likely_benign": "Likely benign",
    "insufficient_evidence": "Insufficient evidence",
    "needs_investigation": "Needs investigation",
    "low_priority_review": "Low priority",
}
SLACK_RE = re.compile(r"^https://hooks\.slack\.com/services/[A-Za-z0-9/_-]{20,200}$")
DISCORD_RE = re.compile(
    r"^https://(discord\.com|discordapp\.com)/api/webhooks/\d{5,30}/[A-Za-z0-9_-]{20,120}$"
)
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,190}\.[A-Za-z]{2,24}$")
MAX_ATTEMPTS = 4
_transport: httpx.AsyncBaseTransport | None = None  # tests only


class ChannelError(ValueError):
    """Operator-readable; never contains a secret."""


# --------------------------------------------------------------------------- configuration


class Rules(BaseModel):
    model_config = ConfigDict(extra="forbid")
    events: list[str] = Field(
        default_factory=lambda: [
            "alert_triaged",
            "case_verdict",
            "incident_opened",
            "brand_lookalike",
            "sla_breach",
        ]
    )
    min_severity: str = "high"

    @field_validator("events")
    @classmethod
    def _events(cls, v: list[str]) -> list[str]:
        bad = sorted(set(v) - set(EVENTS))
        if bad:
            raise ValueError(f"unknown events {bad}")
        return sorted(set(v))

    @field_validator("min_severity")
    @classmethod
    def _sev(cls, v: str) -> str:
        if v not in SEV_ORDER:
            raise ValueError("min_severity must be one of " + ", ".join(SEV_ORDER))
        return v


def validate_channel(
    kind: str, config: dict[str, Any], secret: str | None, *, existing_secret: bool
) -> dict[str, Any]:
    """Returns the normalised config; raises ChannelError."""
    if kind not in KINDS:
        raise ChannelError("unknown channel type")
    cfg: dict[str, Any] = {}
    if kind == "telegram":
        ids = [
            x.strip()
            for x in str(config.get("chat_ids") or "").replace(";", ",").split(",")
            if x.strip()
        ]
        if not ids or not all(re.fullmatch(r"-?\d{3,20}|@[A-Za-z0-9_]{5,32}", x) for x in ids):
            raise ChannelError(
                "enter one or more Telegram chat ids (e.g. -1001234567890) or @channel names"
            )
        cfg["chat_ids"] = ids[:10]
    elif kind == "email":
        host = str(config.get("smtp_host") or "").strip()
        if not re.fullmatch(r"[A-Za-z0-9.-]{3,253}", host):
            raise ChannelError("enter the SMTP server host name")
        port = int(config.get("smtp_port") or 587)
        if port not in (465, 587, 25, 2525):
            raise ChannelError("SMTP port must be 465 (TLS) or 587/25/2525 (STARTTLS)")
        try:  # never a cloud metadata / link-local address (resolved again before sending)
            netguard.literal_check_not_metadata(f"smtp://{host}:{port}")
        except netguard.UnsafeDestination as exc:
            raise ChannelError(str(exc)) from exc
        sender = str(config.get("from_address") or "").strip()
        to = [
            x.strip() for x in str(config.get("to") or "").replace(";", ",").split(",") if x.strip()
        ]
        if not EMAIL_RE.match(sender):
            raise ChannelError("enter a valid sender address")
        if not to or not all(EMAIL_RE.match(x) for x in to):
            raise ChannelError("enter one or more valid recipient addresses")
        cfg.update(
            smtp_host=host,
            smtp_port=port,
            from_address=sender,
            to=to[:20],
            username=str(config.get("username") or "").strip()[:200] or None,
        )
    else:
        if secret is None and not existing_secret:
            raise ChannelError("enter the webhook URL")
        if secret is not None and not (SLACK_RE if kind == "slack" else DISCORD_RE).match(
            secret.strip()
        ):
            raise ChannelError(
                "only Slack incoming webhooks (https://hooks.slack.com/services/…) are accepted"
                if kind == "slack"
                else "only Discord webhooks (https://discord.com/api/webhooks/…) are accepted"
            )
    return cfg


async def settings(db: AsyncSession) -> dict[str, Any]:
    from vexora.core.settings.models import SystemSetting

    row = await db.get(SystemSetting, SETTINGS_KEY)
    return {"public_url": ((row.value or {}).get("public_url") if row else None) or None}


# --------------------------------------------------------------------------- events


def first_items(items: list[Any] | None, n: int = 3) -> list[str]:
    out = []
    for x in items or []:
        if isinstance(x, dict):
            x = x.get("description") or x.get("statement") or ""
        if x:
            out.append(str(x)[:300])
        if len(out) >= n:
            break
    return out


async def emit(
    db: AsyncSession,
    event: str,
    *,
    title: str,
    severity: str,
    path: str,
    facts: list[tuple[str, str]],
    analysis: dict[str, Any] | None = None,
) -> int:
    """Queue the event for every enabled channel whose rules match. Returns deliveries queued."""
    from vexora.integrations.notify.models import NotificationChannel, NotificationDelivery

    channels = (
        await db.scalars(select(NotificationChannel).where(NotificationChannel.enabled.is_(True)))
    ).all()
    sev = severity if severity in SEV_ORDER else "medium"
    a = analysis or {}
    verdict = (
        a.get("verdict") or (a.get("ai_assessment") or {}).get("verdict") or a.get("assessment")
    )
    confidence = (
        a.get("confidence")
        or (a.get("ai_assessment") or {}).get("confidence")
        or (a.get("report") or {}).get("confidence")
    )
    payload = {
        "event": event,
        "event_label": EVENTS.get(event, event),
        "title": title[:300],
        "severity": sev,
        "path": path,
        "facts": [[k, str(v)[:200]] for k, v in facts if v not in (None, "")],
        "verdict": VERDICT_LABEL.get(str(verdict), str(verdict).replace("_", " "))
        if verdict
        else None,
        "confidence": confidence,
        "rationale": (a.get("verdict_rationale") or "")[:1200] or None,
        "summary": (a.get("summary") or "")[:1500] or None,
        "findings": first_items(a.get("evidence") or a.get("findings")),
        "next_steps": first_items(a.get("recommended_next_steps")),
        "at": utcnow().isoformat(),
    }
    n = 0
    for ch in channels:
        rules = Rules.model_validate(ch.rules or {})
        if event not in rules.events or SEV_ORDER.index(sev) < SEV_ORDER.index(rules.min_severity):
            continue
        db.add(
            NotificationDelivery(
                id=uuid.uuid4(),
                channel_id=ch.id,
                event=event,
                title=payload["title"],
                severity=sev,
                payload=payload,
                status="pending",
            )
        )
        n += 1
    return n  # the caller commits, so the notification is saved with the change it reports


async def safe(coro: Any) -> None:
    """Run a notification hook; a notification problem never breaks triage, cases or incidents."""
    try:
        await coro
    except Exception:
        log.exception("notification hook failed")


async def alert_triaged(db: AsyncSession, run_id: uuid.UUID, output: dict[str, Any]) -> None:
    from vexora.soc_operations.alerts.models import Alert

    alerts = (await db.scalars(select(Alert).where(Alert.orchestration_run_id == run_id))).all()
    if not alerts:
        return
    top = max(alerts, key=lambda a: SEV_ORDER.index(a.severity) if a.severity in SEV_ORDER else 0)
    await emit(
        db,
        "alert_triaged",
        title=top.title,
        severity=top.severity,
        path=f"/alerts/{top.id}",
        facts=[
            ("Asset", top.asset),
            ("Source", f"{top.source_vendor} · rule {top.rule_id or '—'}"),
            ("Event time", top.event_time.strftime("%Y-%m-%d %H:%M UTC")),
            ("Alerts in run", str(len(alerts)) if len(alerts) > 1 else None),
            (
                "Triage outcome",
                VERDICT_LABEL.get(str(output.get("assessment")), output.get("assessment")),
            ),
        ],
        analysis=output,
    )


async def case_verdict(
    db: AsyncSession, inv: Any, by: str, analysis: dict[str, Any] | None = None
) -> None:
    from vexora.soc_operations.investigations.service import ref

    data = dict(analysis or {})
    data.setdefault("verdict", inv.verdict)
    if inv.conclusion:
        data.setdefault("verdict_rationale", inv.conclusion.removeprefix("[AI] "))
    await emit(
        db,
        "case_verdict",
        title=f"{ref(inv)} {inv.title}",
        severity=inv.severity,
        path=f"/investigations/{inv.id}",
        facts=[
            ("Verdict by", "AI (awaiting analyst confirmation)" if by == "ai" else "Analyst"),
            ("Status", inv.status.replace("_", " ")),
        ],
        analysis=data,
    )


async def incident_opened(db: AsyncSession, inc: Any) -> None:
    await emit(
        db,
        "incident_opened",
        title=f"INC-{inc.number:04d} {inc.title}",
        severity=inc.severity,
        path=f"/incidents/{inc.id}",
        facts=[
            ("Priority", inc.priority),
            ("Category", inc.category.replace("_", " ")),
            ("Opened by", "automation" if inc.created_by_id is None else "analyst"),
        ],
        analysis={"summary": inc.summary} if inc.summary else None,
    )


# --------------------------------------------------------------------------- formatting


def _link(p: dict[str, Any], base: str | None) -> str | None:
    return f"{base.rstrip('/')}{p['path']}" if base else None


def text_message(p: dict[str, Any], base: str | None) -> str:
    lines = [f"{SEV_EMOJI.get(p['severity'], '')} VEXORA · {p['event_label']}", p["title"], ""]
    lines += [f"Severity: {p['severity']}"] + [f"{k}: {v}" for k, v in p["facts"]]
    if p.get("verdict"):
        lines += [
            "",
            f"AI verdict: {p['verdict']}"
            + (f" ({p['confidence']} confidence)" if p.get("confidence") else ""),
        ]
    if p.get("rationale"):
        lines += [p["rationale"]]
    if p.get("summary") and p.get("summary") != p.get("rationale"):
        lines += ["", "Summary:", p["summary"]]
    if p.get("findings"):
        lines += ["", "Key findings:"] + [f"• {f}" for f in p["findings"]]
    if p.get("next_steps"):
        lines += ["", "Recommended next steps:"] + [
            f"{i}. {s}" for i, s in enumerate(p["next_steps"], 1)
        ]
    if u := _link(p, base):
        lines += ["", f"Open in VEXORA: {u}"]
    return "\n".join(lines)[:3900]


def slack_message(p: dict[str, Any], base: str | None) -> dict[str, Any]:
    blocks: list[dict[str, Any]] = [
        {
            "type": "header",
            "text": {
                "type": "plain_text",
                "text": f"{SEV_EMOJI.get(p['severity'], '')} {p['title']}"[:150],
            },
        },
        {
            "type": "context",
            "elements": [
                {
                    "type": "mrkdwn",
                    "text": f"*VEXORA* · {p['event_label']} · severity *{p['severity']}*",
                }
            ],
        },
        {
            "type": "section",
            "fields": [{"type": "mrkdwn", "text": f"*{k}*\n{v}"} for k, v in p["facts"][:10]],
        },
    ]
    if p.get("verdict"):
        conf = f" _({p['confidence']} confidence)_" if p.get("confidence") else ""
        blocks.append(
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f"*AI verdict: {p['verdict']}*{conf}\n{p.get('rationale') or ''}"[
                        :2900
                    ],
                },
            }
        )
    if p.get("summary") and p.get("summary") != p.get("rationale"):
        blocks.append(
            {
                "type": "section",
                "text": {"type": "mrkdwn", "text": f"*Summary*\n{p['summary']}"[:2900]},
            }
        )
    if p.get("findings"):
        blocks.append(
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": "*Key findings*\n" + "\n".join(f"• {f}" for f in p["findings"]),
                },
            }
        )
    if p.get("next_steps"):
        blocks.append(
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": "*Recommended next steps*\n"
                    + "\n".join(f"{i}. {s}" for i, s in enumerate(p["next_steps"], 1)),
                },
            }
        )
    if u := _link(p, base):
        blocks.append(
            {
                "type": "actions",
                "elements": [
                    {
                        "type": "button",
                        "text": {"type": "plain_text", "text": "Open in VEXORA"},
                        "url": u,
                    }
                ],
            }
        )
    return {"text": f"VEXORA · {p['event_label']}: {p['title']}"[:300], "blocks": blocks}


def discord_message(p: dict[str, Any], base: str | None) -> dict[str, Any]:
    desc = []
    if p.get("verdict"):
        desc.append(
            f"**AI verdict: {p['verdict']}**"
            + (f" ({p['confidence']} confidence)" if p.get("confidence") else "")
        )
    if p.get("rationale"):
        desc.append(p["rationale"])
    if p.get("summary") and p.get("summary") != p.get("rationale"):
        desc += ["", "**Summary**", p["summary"]]
    fields = [{"name": k, "value": v[:1000], "inline": True} for k, v in p["facts"][:9]]
    if p.get("findings"):
        fields.append(
            {
                "name": "Key findings",
                "value": "\n".join(f"• {f}" for f in p["findings"])[:1000],
                "inline": False,
            }
        )
    if p.get("next_steps"):
        fields.append(
            {
                "name": "Recommended next steps",
                "value": "\n".join(f"{i}. {s}" for i, s in enumerate(p["next_steps"], 1))[:1000],
                "inline": False,
            }
        )
    embed: dict[str, Any] = {
        "title": p["title"][:250],
        "description": "\n".join(desc)[:4000],
        "color": SEV_COLOR.get(p["severity"], 0x64748B),
        "fields": fields,
        "footer": {"text": f"VEXORA · {p['event_label']} · {p['severity']}"},
        "timestamp": p["at"],
    }
    if u := _link(p, base):
        embed["url"] = u
    return {"username": "VEXORA", "embeds": [embed]}


def email_message(p: dict[str, Any], base: str | None) -> tuple[str, str, str]:
    subject = f"[VEXORA] [{p['severity'].upper()}] {p['event_label']}: {p['title']}"[:250]
    e = html.escape
    rows = "".join(
        f"<tr><td style='color:#64748b;padding:2px 12px 2px 0'>{e(k)}</td><td>{e(v)}</td></tr>"
        for k, v in [("Severity", p["severity"]), *p["facts"]]
    )
    parts = [
        f"<h2 style='margin:0 0 4px'>{e(p['title'])}</h2>"
        f"<p style='color:#64748b;margin:0 0 12px'>VEXORA · {e(p['event_label'])}</p>"
        f"<table style='font-size:14px;margin-bottom:12px'>{rows}</table>"
    ]
    if p.get("verdict"):
        conf = f" ({e(str(p['confidence']))} confidence)" if p.get("confidence") else ""
        parts.append(
            f"<p><b>AI verdict: {e(p['verdict'])}</b>{conf}<br>{e(p.get('rationale') or '')}</p>"
        )
    if p.get("summary") and p.get("summary") != p.get("rationale"):
        parts.append(f"<p><b>Summary</b><br>{e(p['summary'])}</p>")
    if p.get("findings"):
        parts.append(
            "<p><b>Key findings</b></p><ul>"
            + "".join(f"<li>{e(f)}</li>" for f in p["findings"])
            + "</ul>"
        )
    if p.get("next_steps"):
        parts.append(
            "<p><b>Recommended next steps</b></p><ol>"
            + "".join(f"<li>{e(s)}</li>" for s in p["next_steps"])
            + "</ol>"
        )
    if u := _link(p, base):
        parts.append(f"<p><a href='{e(u)}'>Open in VEXORA</a></p>")
    style = "font-family:system-ui,Segoe UI,sans-serif;font-size:14px;color:#0b1424"
    body = f"<div style='{style}'>{''.join(parts)}</div>"
    return subject, text_message(p, base), body


# --------------------------------------------------------------------------- delivery


async def _post(url: str, json: dict[str, Any]) -> None:
    async with httpx.AsyncClient(timeout=15, follow_redirects=False, transport=_transport) as http:
        r = await http.post(url, json=json)
    if r.status_code >= 300:
        raise ChannelError(f"HTTP {r.status_code}")


async def _smtp_guard(cfg: dict[str, Any]) -> None:
    """Resolve the SMTP host right before sending: no metadata / link-local address."""
    try:
        await netguard.check_not_metadata(f"smtp://{cfg['smtp_host']}:{cfg['smtp_port']}")
    except netguard.UnsafeDestination as exc:
        if isinstance(exc.__cause__, OSError):
            return  # does not resolve: smtplib reports the connection failure itself
        raise ChannelError(f"SMTP: {exc}") from exc


def _smtp_send(
    cfg: dict[str, Any], password: str | None, subject: str, text: str, body: str
) -> None:
    msg = EmailMessage()
    msg["Subject"], msg["From"], msg["To"] = subject, cfg["from_address"], ", ".join(cfg["to"])
    msg.set_content(text)
    msg.add_alternative(body, subtype="html")
    ctx = ssl.create_default_context()
    if cfg["smtp_port"] == 465:
        with smtplib.SMTP_SSL(cfg["smtp_host"], 465, timeout=20, context=ctx) as s:
            if cfg.get("username"):
                s.login(cfg["username"], password or "")
            s.send_message(msg)
    else:
        with smtplib.SMTP(cfg["smtp_host"], cfg["smtp_port"], timeout=20) as s:
            s.starttls(context=ctx)  # TLS is mandatory: no plaintext relay
            if cfg.get("username"):
                s.login(cfg["username"], password or "")
            s.send_message(msg)


async def send(db: AsyncSession, ch: Any, p: dict[str, Any]) -> None:
    base = (await settings(db))["public_url"]
    secret = crypto.decrypt(ch.secret_enc, purpose=PURPOSE) if ch.secret_enc else None
    if ch.kind == "slack":
        await _post(secret or "", slack_message(p, base))
    elif ch.kind == "discord":
        await _post(secret or "", discord_message(p, base))
    elif ch.kind == "telegram":
        from vexora.ai_intelligence.telegram import service as bot

        row = await bot.load(db)
        token_enc = ((row.value or {}) if row else {}).get("token_enc")
        if not token_enc:
            raise ChannelError("configure the Telegram bot token first")
        token = crypto.decrypt(token_enc, purpose=bot.PURPOSE)
        for chat in ch.config.get("chat_ids") or []:
            try:
                await bot.call(
                    token,
                    "sendMessage",
                    {
                        "chat_id": chat,
                        "text": text_message(p, base),
                        "disable_web_page_preview": True,
                    },
                    transport=_transport,
                )
            except Exception as exc:  # the URL holds the token: report the type only
                raise ChannelError(f"Telegram chat {chat}: {type(exc).__name__}") from exc
    elif ch.kind == "email":
        subject, text, body = email_message(p, base)
        await _smtp_guard(ch.config)
        try:
            await asyncio.to_thread(_smtp_send, ch.config, secret, subject, text, body)
        except (smtplib.SMTPException, OSError) as exc:
            raise ChannelError(f"SMTP: {type(exc).__name__}: {str(exc)[:160]}") from exc


async def deliver(db: AsyncSession, limit: int = 20) -> int:
    """Worker hook: send due deliveries; retry with backoff, give up after MAX_ATTEMPTS."""
    from vexora.integrations.notify.models import NotificationChannel, NotificationDelivery

    rows = (
        await db.scalars(
            select(NotificationDelivery)
            .where(
                NotificationDelivery.status == "pending",
                NotificationDelivery.next_attempt_at <= utcnow(),
            )
            .order_by(NotificationDelivery.created_at)
            .limit(limit)
            .with_for_update(skip_locked=True)
        )
    ).all()
    for d in rows:
        ch = await db.get(NotificationChannel, d.channel_id)
        d.attempts += 1
        try:
            if ch is None or not ch.enabled:
                raise ChannelError("channel disabled or deleted")
            await send(db, ch, d.payload)
            d.status, d.sent_at, d.error = "sent", utcnow(), None
            ch.last_sent_at, ch.last_error = utcnow(), None
        except Exception as exc:
            d.error = str(exc)[:500] if isinstance(exc, ChannelError) else type(exc).__name__
            if ch is not None:
                ch.last_error = d.error
            if d.attempts >= MAX_ATTEMPTS:
                d.status = "failed"
            else:
                d.next_attempt_at = utcnow() + timedelta(seconds=30 * 2**d.attempts)
    if rows:
        await db.commit()
    return len(rows)


def parse_rules(raw: dict[str, Any] | None) -> dict[str, Any]:
    try:
        return Rules.model_validate(raw or {}).model_dump()
    except ValidationError as exc:
        raise ChannelError("; ".join(e["msg"] for e in exc.errors())) from exc


# --------------------------------------------------------------------------- account e-mail


async def account_mail_channel_id(db: AsyncSession) -> uuid.UUID | None:
    """The channel pinned in Settings → Security (settings.manage), if any."""
    from vexora.core.settings import service as settings_service

    cid = (await settings_service.load(db)).security.account_mail_channel_id
    return uuid.UUID(cid) if cid else None


async def account_mail_channel(db: AsyncSession) -> Any | None:
    """The SMTP settings used for account e-mail (password reset): only the e-mail channel an
    administrator pinned in Settings → Security, never one picked by name, so a holder of
    integrations.* cannot choose where reset links go. None (mail not configured) when nothing
    is pinned or the pinned channel is gone, disabled or not e-mail. Its recipients are
    ignored; account mail goes to the user only."""
    from vexora.integrations.notify.models import NotificationChannel

    cid = await account_mail_channel_id(db)
    if cid is None:
        return None
    ch = await db.get(NotificationChannel, cid)
    if ch is None or ch.kind != "email" or not ch.enabled:
        return None
    return ch


async def send_account_email(db: AsyncSession, to: str, subject: str, text: str, body: str) -> None:
    """Send one account e-mail to ``to``; raises ChannelError when it cannot be sent."""
    ch = await account_mail_channel(db)
    if ch is None:
        raise ChannelError("no enabled e-mail channel")
    if not EMAIL_RE.match(to):
        raise ChannelError("the account has no deliverable e-mail address")
    secret = crypto.decrypt(ch.secret_enc, purpose=PURPOSE) if ch.secret_enc else None
    cfg = {**ch.config, "to": [to]}
    await _smtp_guard(cfg)
    try:
        await asyncio.to_thread(_smtp_send, cfg, secret, subject, text, body)
    except (smtplib.SMTPException, OSError) as exc:
        raise ChannelError(f"SMTP: {type(exc).__name__}: {str(exc)[:160]}") from exc
