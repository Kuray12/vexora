"""Alert import from the syslog queue (``fetch_page`` + ``normalize`` like any adapter).

The receiver stores parsed threat events in ``syslog_messages``. The connector's normal
sync job reads them in pages; rows are deleted in the same transaction that stores the
alerts, so a failed page is retried and nothing is lost or imported twice.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.automation.response import ingest as ig
from vexora.db.base import utcnow
from vexora.integrations.connectors import common as cm
from vexora.integrations.connectors.base import (
    CanonicalAlert,
    ConnectorError,
    FetchPage,
    RawEvent,
)
from vexora.integrations.syslog import status
from vexora.integrations.syslog.models import SyslogMessage


def _slug(v: Any, default: str) -> str:
    s = "-".join(str(v or "").lower().split())[:32]
    return s or default


class _Fgt(ig.FortiGateUtmLogs):
    vendor, product = "fortinet", "fortigate"


class _Pan(ig.PanOSThreatLogs):
    vendor, product = "paloalto", "pan-os"


MALWARE_WORDS = ("malware", "virus", "trojan", "ransom", "worm", "backdoor", "botnet", "spyware")


class SyslogQueue:
    def __init__(self, db: AsyncSession, connector: Any) -> None:
        self.db, self.c = db, connector
        cfg = connector.config or {}
        self.pan = _Pan()
        self.pan.log_timezone = cfg.get("log_timezone") or "UTC"
        self.fgt = _Fgt()
        self.checked = False

    async def aclose(self) -> None:
        return None

    async def fetch_page(self, since_ms: int, token: Any | None, size: int) -> FetchPage:
        if not self.checked:
            self.checked = True
            if not status.running(await status.load()):
                raise ConnectorError(
                    "the syslog receiver is not running "
                    "(docker compose --profile syslog up -d syslog)"
                )
        rows = (
            await self.db.scalars(
                select(SyslogMessage)
                .where(SyslogMessage.connector_id == self.c.id)
                .order_by(SyslogMessage.id)
                .limit(size)
                .with_for_update(skip_locked=True)
            )
        ).all()
        if rows:
            await self.db.execute(
                delete(SyslogMessage).where(SyslogMessage.id.in_([r.id for r in rows]))
            )
        events = [
            RawEvent(
                source_event_id=r.event_id,
                source_ref=f"syslog from {r.source_ip}",
                document={**r.document, "_received_at": r.received_at.isoformat()},
                sort=[],
                time_ms=r.time_ms or cm.to_ms(r.received_at),
            )
            for r in rows
        ]
        return FetchPage(events, "next" if len(rows) == size else None)

    def normalize(self, ev: RawEvent) -> CanonicalAlert:
        fmt = ev.document.get("_format")
        if fmt == "fortigate":
            return self.fgt.normalize(ev)
        if fmt == "panos":
            return self.pan.normalize(ev)
        if fmt == "huawei":
            return _huawei(ev)
        return _cef_leef(ev)


def _received(ev: RawEvent) -> str:
    return str(ev.document.get("_received_at") or utcnow().isoformat())


def _huawei(ev: RawEvent) -> CanonicalAlert:
    d = ev.document
    av = d.get("_module") == "AV"
    ents: list[dict[str, str]] = []
    cm.entity(ents, "ip", d.get("SrcIp"))
    cm.entity(ents, "ip", d.get("DstIp"))
    if str(d.get("User") or "").lower() not in ("", "unknown", "-"):
        cm.entity(ents, "user", d.get("User"))
    name = d.get("VirusName") if av else d.get("SignName")
    sev = "high" if av else ig._sev_word(d.get("Severity"))
    return cm.make_alert(
        ev,
        vendor="huawei",
        product="usg",
        title=f"{name or d.get('_message') or 'Threat'}: {d.get('SrcIp')} → {d.get('DstIp')} "
        f"({d.get('Action')})",
        severity=sev,
        source_severity=str(d.get("Severity") or ("virus" if av else "?")),
        time_raw=_received(ev),
        source_alert_id=d.get("SyslogId"),
        rule_id=str(d.get("SignId") or d.get("VirusName") or "")[:64] or None,
        rule_groups=[
            str(x)
            for x in [d.get("_module"), d.get("Category"), d.get("Action"), d.get("Policy")]
            if x
        ],
        category="malware" if av else "network",
        signals=["malware_detected"] if av else [],
        entities=ents,
    )


def _cef_leef(ev: RawEvent) -> CanonicalAlert:
    d = ev.document
    leef = d.get("_format") == "leef"
    src = d.get("src") or d.get("srcip")
    dst = d.get("dst") or d.get("dstip")
    ents: list[dict[str, str]] = []
    cm.entity(ents, "ip", src)
    cm.entity(ents, "ip", dst)
    for k in ("suser", "duser", "usrName"):
        cm.entity(ents, "user", d.get(k))
    for k in ("shost", "dhost", "identHostName"):
        cm.entity(ents, "host", d.get(k))
    cm.entity(ents, "url", d.get("request") or d.get("url"))
    cm.entity(ents, "domain", d.get("destinationDnsDomain"))
    cm.entity(ents, "file_hash", d.get("fileHash"))
    name = str(d.get("name") or d.get("signature_id") or "Event")
    text = f"{name} {d.get('cat') or ''}".lower()
    malware = any(w in text for w in MALWARE_WORDS)
    action = d.get("act") or d.get("action")
    sev_raw = str(d.get("severity") or d.get("sev") or "")
    from vexora.integrations.syslog.parsers import _num_sev

    epoch = d.get("rt") or d.get("devTime")
    ms = cm.to_int(epoch) if str(epoch or "").isdigit() else None
    return cm.make_alert(
        ev,
        vendor=_slug(d.get("device_vendor"), "syslog"),
        product=_slug(d.get("device_product"), "leef" if leef else "cef"),
        title=f"{name}: {src or '?'} → {dst or '?'}" + (f" ({action})" if action else ""),
        severity=_num_sev(sev_raw),
        source_severity=sev_raw or "?",
        time_raw=cm.from_ms(ev.time_ms).isoformat() if ms and ev.time_ms else _received(ev),
        source_alert_id=d.get("externalId") or d.get("eventId"),
        rule_id=str(d.get("signature_id") or "")[:64] or None,
        rule_groups=[str(x) for x in [d.get("cat"), action, d.get("cs1")] if x],
        category="malware" if malware else "network",
        signals=["malware_detected"] if malware else [],
        entities=ents,
    )
