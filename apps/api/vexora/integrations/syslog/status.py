"""Receiver heartbeat and per-sender statistics, kept in one system_settings row."""

from __future__ import annotations

import ipaddress
from datetime import datetime, timedelta
from typing import Any

from vexora.db.base import utcnow
from vexora.integrations.connectors.base import CheckResult, TestResult

KEY = "syslog_receiver"
STALE = timedelta(seconds=90)


async def load() -> dict[str, Any] | None:
    from vexora.core.settings.models import SystemSetting
    from vexora.db.session import get_sessionmaker

    async with get_sessionmaker()() as db:
        row = await db.get(SystemSetting, KEY)
        return dict(row.value) if row else None


def running(st: dict[str, Any] | None, now: datetime | None = None) -> bool:
    if not st or not st.get("heartbeat"):
        return False
    try:
        beat = datetime.fromisoformat(st["heartbeat"])
    except ValueError:
        return False
    return (now or utcnow()) - beat < STALE


def last_seen(st: dict[str, Any] | None, sources: str | None) -> tuple[str | None, str | None]:
    """Most recent message time and sender among the connector's sender addresses."""
    from vexora.integrations.syslog.config import parse_sources

    nets = parse_sources(sources)
    best: tuple[str | None, str | None] = (None, None)
    for ip, info in ((st or {}).get("senders") or {}).items():
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if any(addr in n for n in nets) and (best[0] is None or info.get("last_at", "") > best[0]):
            best = (info.get("last_at"), ip)
    return best


async def receiver_check(sources: str | None) -> TestResult:
    st = await load()
    up = running(st)
    checks = [
        CheckResult(
            "receiver",
            "Syslog receiver",
            up,
            f"running ({', '.join(map(str, (st or {}).get('ports', [])))})"
            if up
            else "not running: start it with 'docker compose --profile syslog up -d syslog'",
        )
    ]
    when, ip = last_seen(st, sources)
    checks.append(
        CheckResult(
            "messages",
            "Messages from the device",
            True,  # informational: a quiet device is not an error
            f"last message {when} from {ip}"
            if when
            else "none received yet from the configured senders",
        )
    )
    return TestResult(ok=up, checks=checks)
