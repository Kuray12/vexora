"""Alert ingestion from EDR and firewall connectors (opt-in per connector).

Each mixin adds ``fetch_page()`` and ``normalize()`` to a response adapter, so the same
pipeline as SIEM connectors stores the alerts, correlates their entities and hands them to
the orchestrator. Events below the connector's minimum severity are not imported.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import re
import xml.etree.ElementTree as ET
from datetime import UTC, datetime
from typing import Any
from zoneinfo import ZoneInfo

from vexora.integrations.connectors import common as cm
from vexora.integrations.connectors.base import CanonicalAlert, ConnectorError, FetchPage, RawEvent

RANK = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _sev_from_score(score: Any) -> str:
    n = cm.to_int(score)
    if n is None:
        return "medium"
    return (
        "critical"
        if n >= 80
        else "high"
        if n >= 60
        else "medium"
        if n >= 40
        else "low"
        if n >= 20
        else "informational"
    )


def _sev_word(v: Any, default: str = "medium") -> str:
    w = str(v or "").strip().lower()
    return {
        "info": "informational",
        "information": "informational",
        "warning": "medium",
        "notice": "low",
        "emergency": "critical",
        "alert": "critical",
        "error": "high",
    }.get(w, w if w in RANK else default)


class _Ingest:
    vendor = ""
    product = ""
    min_severity = "medium"

    def keep(self, severity: str) -> bool:
        return RANK.get(severity, 2) >= RANK.get(self.min_severity, 2)

    @staticmethod
    def event(eid: str, ref: str, doc: dict[str, Any], when: datetime | None) -> RawEvent:
        return RawEvent(
            source_event_id=eid[:256],
            source_ref=ref[:512],
            document=doc,
            sort=[],
            time_ms=cm.to_ms(when) if when else None,
        )


# --------------------------------------------------------------------------- CrowdStrike


class CrowdStrikeAlerts(_Ingest):
    """Falcon Alerts API v2 (scope: Alerts read)."""

    def _cs_sev(self, a: dict[str, Any]) -> str:
        return _sev_word(a.get("severity_name"), "") or _sev_from_score(a.get("severity"))

    async def fetch_page(self, since_ms: int, token: Any | None, size: int) -> FetchPage:
        offset, limit = int(token or 0), min(size, 1000)
        since = cm.from_ms(since_ms).strftime("%Y-%m-%dT%H:%M:%SZ")
        q = await self._json(
            "GET",
            "/alerts/queries/alerts/v2",  # type: ignore[attr-defined]
            params={
                "filter": f"created_timestamp:>='{since}'",
                "sort": "created_timestamp.asc",
                "limit": limit,
                "offset": offset,
            },
        )
        ids = q.get("resources") or []
        if not ids:
            return FetchPage([], None)
        d = await self._json(
            "POST",
            "/alerts/entities/alerts/v2",  # type: ignore[attr-defined]
            json={"composite_ids": ids},
        )
        events = []
        for a in d.get("resources") or []:
            if not isinstance(a, dict) or not self.keep(self._cs_sev(a)):
                continue
            cid = str(a.get("composite_id") or a.get("id"))
            events.append(
                self.event(
                    f"falcon/{cid}",
                    f"falcon alert {cid}",
                    a,
                    cm.parse_iso(a.get("created_timestamp")),
                )
            )
        more = len(ids) == limit and offset + limit < 10_000
        return FetchPage(events, offset + limit if more else None)

    def normalize(self, ev: RawEvent) -> CanonicalAlert:
        a = ev.document
        dev = a.get("device") or {}
        ents: list[dict[str, str]] = []
        host = dev.get("hostname") or a.get("hostname")
        cm.entity(ents, "host", host)
        for k in ("local_ip", "external_ip"):
            cm.entity(ents, "ip", dev.get(k))
        cm.entity(ents, "user", a.get("user_name"))
        for k in ("sha256", "md5"):
            cm.entity(ents, "file_hash", a.get(k))
        cm.entity(ents, "process", a.get("filename"))
        tactics = [t for t in [a.get("tactic")] if t]
        techs = cm.techniques([a.get("technique_id")])
        text = f"{a.get('name')} {a.get('tactic')} {a.get('display_name')}".lower()
        malware = "malware" in text or bool(a.get("sha256") and a.get("pattern_disposition"))
        category = "malware" if malware else cm.category_from_tactics(tactics, "detection_rule")
        signals = (["malware_detected"] if malware else []) + cm.signals_from_tactics(tactics)
        sev = self._cs_sev(a)
        return cm.make_alert(
            ev,
            vendor=self.vendor,
            product=self.product,
            title=a.get("display_name") or a.get("name") or a.get("description"),
            severity=sev,
            source_severity=f"{a.get('severity_name') or sev} ({a.get('severity')})",
            source_level=cm.to_int(a.get("severity")),
            time_raw=a.get("created_timestamp"),
            source_alert_id=a.get("composite_id"),
            rule_id=a.get("pattern_id"),
            rule_groups=[str(x) for x in [a.get("product"), a.get("type")] if x],
            category=category,
            signals=signals,
            techniques_=techs,
            tactics=tactics,
            entities=ents,
            asset=host,
            raw_keep=(
                "composite_id",
                "name",
                "display_name",
                "description",
                "severity",
                "severity_name",
                "tactic",
                "technique_id",
                "created_timestamp",
                "status",
                "falcon_host_link",
            ),
        )


# --------------------------------------------------------------------------- SentinelOne


class SentinelOneThreats(_Ingest):
    API = "/web/api/v2.1"

    @staticmethod
    def _s1_sev(t: dict[str, Any]) -> str:
        conf = str((t.get("threatInfo") or {}).get("confidenceLevel") or "").lower()
        return {"malicious": "high", "suspicious": "medium"}.get(conf, "low")

    async def fetch_page(self, since_ms: int, token: Any | None, size: int) -> FetchPage:
        params: dict[str, Any] = {
            "createdAt__gte": cm.from_ms(since_ms).strftime("%Y-%m-%dT%H:%M:%S.000000Z"),
            "sortBy": "createdAt",
            "sortOrder": "asc",
            "limit": min(size, 1000),
        }
        if token:
            params["cursor"] = token
        if getattr(self, "site_id", None):
            params["siteIds"] = self.site_id  # type: ignore[attr-defined]
        d = await self._json("GET", f"{self.API}/threats", params=params)  # type: ignore[attr-defined]
        events = []
        for t in d.get("data") or []:
            if not isinstance(t, dict) or not self.keep(self._s1_sev(t)):
                continue
            ti = t.get("threatInfo") or {}
            events.append(
                self.event(
                    f"s1/{t.get('id')}",
                    f"sentinelone threat {t.get('id')}",
                    t,
                    cm.parse_iso(ti.get("createdAt") or t.get("createdAt")),
                )
            )
        return FetchPage(events, (d.get("pagination") or {}).get("nextCursor") or None)

    def normalize(self, ev: RawEvent) -> CanonicalAlert:
        t = ev.document
        ti, agent = t.get("threatInfo") or {}, t.get("agentRealtimeInfo") or {}
        det = t.get("agentDetectionInfo") or {}
        ents: list[dict[str, str]] = []
        host = agent.get("agentComputerName")
        cm.entity(ents, "host", host)
        cm.entity(ents, "ip", det.get("agentIpV4"))
        cm.entity(ents, "ip", det.get("externalIp"))
        cm.entity(ents, "user", det.get("agentLastLoggedInUserName"))
        for k in ("sha256", "sha1", "md5"):
            cm.entity(ents, "file_hash", ti.get(k))
        cm.entity(ents, "process", ti.get("originatorProcess"))
        techs, tactics = [], []
        for ind in t.get("indicators") or []:
            for tac in ind.get("tactics") or [] if isinstance(ind, dict) else []:
                tactics.append(str(tac.get("name") or ""))
                techs += [str(x.get("name") or "") for x in tac.get("techniques") or []]
        sev = self._s1_sev(t)
        return cm.make_alert(
            ev,
            vendor=self.vendor,
            product=self.product,
            title=f"{ti.get('threatName') or 'Threat'} "
            f"({ti.get('classification') or 'unclassified'})",
            severity=sev,
            source_severity=str(ti.get("confidenceLevel") or "unknown"),
            time_raw=ti.get("createdAt") or t.get("createdAt"),
            source_alert_id=t.get("id"),
            rule_groups=[
                str(x)
                for x in [
                    ti.get("classification"),
                    ti.get("mitigationStatus"),
                    ti.get("analystVerdict"),
                ]
                if x
            ],
            category="malware",
            signals=["malware_detected"],
            techniques_=cm.techniques(techs),
            tactics=[x for x in tactics if x][:20],
            entities=ents,
            asset=host,
            raw_keep=("id", "threatInfo", "agentRealtimeInfo", "agentDetectionInfo"),
        )


# --------------------------------------------------------------------------- Trellix ePO


def _epo_ip(v: Any) -> str | None:
    """EPOEvents stores IPv4 as a signed integer offset by 2^31."""
    n = cm.to_int(v)
    if n is None:
        return str(v) if v else None
    try:
        return str(ipaddress.IPv4Address((n + 2**31) & 0xFFFFFFFF))
    except ValueError:
        return None


EPO_FIELDS = (
    "AutoID DetectedUTC ReceivedUTC ThreatName ThreatType ThreatCategory "
    "ThreatSeverity ThreatActionTaken TargetHostName TargetIPV4 TargetUserName "
    "TargetFileName SourceIPV4 SourceProcessName AnalyzerName ThreatEventID"
).split()


class TrellixEvents(_Ingest):
    @staticmethod
    def _epo_sev(e: dict[str, Any]) -> str:
        n = cm.to_int(e.get("EPOEvents.ThreatSeverity"))
        return {0: "critical", 1: "critical", 2: "high", 3: "medium", 4: "low"}.get(
            n if n is not None else 3, "informational"
        )

    async def fetch_page(self, since_ms: int, token: Any | None, size: int) -> FetchPage:
        age = max(60_000, int(datetime.now(UTC).timestamp() * 1000) - since_ms)
        select = "(select " + " ".join(f"EPOEvents.{f}" for f in EPO_FIELDS) + ")"
        after = int(token or 0)
        where = (
            f"(where (and (newerThan EPOEvents.ReceivedUTC {age}) (gt EPOEvents.AutoID {after})))"
        )
        rows = (
            await self._cmd(
                "core.executeQuery",
                target="EPOEvents",  # type: ignore[attr-defined]
                select=select,
                where=where,
                order="(order (asc EPOEvents.AutoID))",
            )
            or []
        )
        rows = [r for r in rows if isinstance(r, dict)][:size]
        events = [
            self.event(
                f"epo/{r.get('EPOEvents.AutoID')}",
                f"ePO event {r.get('EPOEvents.AutoID')}",
                r,
                cm.parse_iso(r.get("EPOEvents.DetectedUTC")),
            )
            for r in rows
            if self.keep(self._epo_sev(r))
        ]
        last = cm.to_int(rows[-1].get("EPOEvents.AutoID")) if len(rows) == size else None
        return FetchPage(events, last)

    def normalize(self, ev: RawEvent) -> CanonicalAlert:
        e = {k.split(".", 1)[-1]: v for k, v in ev.document.items()}
        ents: list[dict[str, str]] = []
        cm.entity(ents, "host", e.get("TargetHostName"))
        cm.entity(ents, "ip", _epo_ip(e.get("TargetIPV4")))
        cm.entity(ents, "ip", _epo_ip(e.get("SourceIPV4")))
        cm.entity(ents, "user", e.get("TargetUserName"))
        cm.entity(ents, "process", e.get("SourceProcessName"))
        text = f"{e.get('ThreatType')} {e.get('ThreatCategory')}".lower()
        malware = any(w in text for w in ("virus", "trojan", "malware", "av.", "ransom", "pup"))
        sev = self._epo_sev(ev.document)
        return cm.make_alert(
            ev,
            vendor=self.vendor,
            product=self.product,
            title=f"{e.get('ThreatName') or 'Threat event'} on {e.get('TargetHostName') or '?'}",
            severity=sev,
            source_severity=f"ePO severity {e.get('ThreatSeverity')}",
            source_level=cm.to_int(e.get("ThreatSeverity")),
            time_raw=e.get("DetectedUTC"),
            source_alert_id=e.get("AutoID"),
            rule_id=e.get("ThreatEventID"),
            rule_groups=[
                str(x)
                for x in [
                    e.get("ThreatCategory"),
                    e.get("ThreatActionTaken"),
                    e.get("AnalyzerName"),
                ]
                if x
            ],
            category="malware" if malware else "detection_rule",
            signals=["malware_detected"] if malware else [],
            entities=ents,
            asset=e.get("TargetHostName"),
        )


# --------------------------------------------------------------------------- Acronis


class AcronisIncidents(_Ingest):
    async def fetch_page(self, since_ms: int, token: Any | None, size: int) -> FetchPage:
        params: dict[str, Any] = {"customer_id": self.customer_id}  # type: ignore[attr-defined]
        if token:
            params["cursor"] = token
        d = await self._json("GET", "/api/mdr/v1/incidents", params=params)  # type: ignore[attr-defined]
        items = [i for i in d.get("items") or [] if isinstance(i, dict)]
        events = []
        for i in items:
            when = cm.parse_iso(i.get("created_at") or i.get("incident_time"))
            if when and cm.to_ms(when) < since_ms:
                continue  # the API has no time filter; older incidents were seen before
            if not self.keep(_sev_word(i.get("severity"))):
                continue
            events.append(
                self.event(
                    f"acronis/{i.get('incident_id')}",
                    f"acronis incident {i.get('incident_id')}",
                    i,
                    when,
                )
            )
        return FetchPage(events, d.get("cursor") if items else None)

    def normalize(self, ev: RawEvent) -> CanonicalAlert:
        i = ev.document
        cats = [str(c) for c in i.get("incident_categories") or []]
        ents: list[dict[str, str]] = []
        cm.entity(ents, "host", i.get("host_name"))
        malware = any("MALWARE" in c or "RANSOM" in c for c in cats)
        return cm.make_alert(
            ev,
            vendor=self.vendor,
            product=self.product,
            title=f"Acronis EDR incident {i.get('incident_short_id') or i.get('incident_id')}: "
            + (", ".join(c.replace("_", " ").lower() for c in cats) or "incident"),
            severity=_sev_word(i.get("severity")),
            source_severity=str(i.get("severity") or "?"),
            time_raw=i.get("created_at") or i.get("incident_time"),
            source_alert_id=i.get("incident_id"),
            rule_groups=cats,
            category="malware" if malware else "detection_rule",
            signals=["malware_detected"] if malware else [],
            entities=ents,
            asset=i.get("host_name"),
            raw_keep=(
                "incident_id",
                "incident_short_id",
                "severity",
                "created_at",
                "host_name",
                "incident_categories",
                "verdict",
                "state",
                "incident_link",
                "positivity",
            ),
        )


# --------------------------------------------------------------------------- PAN-OS


PAN_CATEGORY = {
    "virus": "malware",
    "wildfire-virus": "malware",
    "wildfire": "malware",
    "spyware": "malware",
    "vulnerability": "network",
    "url": "network",
    "file": "data_access",
    "data": "data_access",
    "flood": "network",
    "scan": "network",
}


class PanOSThreatLogs(_Ingest):
    log_timezone = "UTC"

    def _local(self, ms: int) -> str:
        return cm.from_ms(ms).astimezone(ZoneInfo(self.log_timezone)).strftime("%Y/%m/%d %H:%M:%S")

    def _when(self, value: Any) -> datetime | None:
        try:
            dt = datetime.strptime(str(value), "%Y/%m/%d %H:%M:%S")
        except ValueError:
            return None
        return dt.replace(tzinfo=ZoneInfo(self.log_timezone)).astimezone(UTC)

    async def _pan(self, params: dict[str, str]) -> ET.Element:
        r = await self.request(
            "POST",
            "/api/",
            data=params,  # type: ignore[attr-defined]
            headers=await self._auth_headers(),
        )  # type: ignore[attr-defined]
        return self._xml(r)  # type: ignore[attr-defined, no-any-return]

    async def fetch_page(self, since_ms: int, token: Any | None, size: int) -> FetchPage:
        skip, n = int(token or 0), min(size, 5000)
        query = f"(receive_time geq '{self._local(since_ms)}')"
        if self.min_severity != "informational":
            query += f" and (severity geq {self.min_severity})"
        root = await self._pan(
            {
                "type": "log",
                "log-type": "threat",
                "nlogs": str(n),
                "skip": str(skip),
                "dir": "forward",
                "query": query,
            }
        )
        job = root.findtext(".//job")
        if not job:
            raise ConnectorError("PAN-OS did not return a log query job")
        for _ in range(30):
            res = await self._pan({"type": "log", "action": "get", "job-id": job})
            if (res.findtext(".//job/status") or "") == "FIN":
                break
            await asyncio.sleep(1)
        else:
            raise ConnectorError("PAN-OS log query did not finish within 30 s")
        entries = res.findall(".//logs/entry")
        events = []
        for e in entries:
            doc = {c.tag: (c.text or "") for c in e}
            when = self._when(doc.get("receive_time"))
            eid = f"panos/{doc.get('serial')}/{doc.get('seqno')}"
            events.append(self.event(eid, f"pan-os threat log {doc.get('seqno')}", doc, when))
        return FetchPage(events, skip + n if len(entries) == n else None)

    def normalize(self, ev: RawEvent) -> CanonicalAlert:
        d = ev.document
        sub = str(d.get("subtype") or "").lower()
        ents: list[dict[str, str]] = []
        for k in ("src", "dst"):
            cm.entity(ents, "ip", d.get(k))
        for k in ("srcuser", "dstuser"):
            cm.entity(ents, "user", d.get(k))
        if sub == "url":
            cm.entity(ents, "url", d.get("misc"))
        signals = (
            ["outbound_c2"]
            if sub == "spyware"
            else ["malware_detected"]
            if PAN_CATEGORY.get(sub) == "malware"
            else []
        )
        threat = re.sub(r"\(\d+\)$", "", str(d.get("threatid") or "")).strip()
        return cm.make_alert(
            ev,
            vendor=self.vendor,
            product=self.product,
            title=f"{threat or sub or 'Threat'}: {d.get('src')} → {d.get('dst')} "
            f"({d.get('action')})",
            severity=_sev_word(d.get("severity")),
            source_severity=str(d.get("severity") or "?"),
            time_raw=when.isoformat() if (when := self._when(d.get("receive_time"))) else None,
            source_alert_id=d.get("seqno"),
            rule_id=str(d.get("threatid") or "")[:64] or None,
            rule_groups=[
                str(x) for x in [sub, d.get("category"), d.get("action"), d.get("rule")] if x
            ],
            category=PAN_CATEGORY.get(sub, "network"),
            signals=signals,
            entities=ents,
        )


# --------------------------------------------------------------------------- FortiGate


FGT_SUBTYPES = ("ips", "virus")


class FortiGateUtmLogs(_Ingest):
    log_device = "disk"

    async def fetch_page(self, since_ms: int, token: Any | None, size: int) -> FetchPage:
        idx, start = (token or (0, 0)) if isinstance(token, (list, tuple)) else (0, 0)
        sub, rows = FGT_SUBTYPES[idx], min(size, 1000)
        r = await self.request(  # type: ignore[attr-defined]
            "GET",
            f"/api/v2/log/{self.log_device}/utm/{sub}",
            params={
                "vdom": self.vdom,
                "start": start,
                "rows": rows,  # type: ignore[attr-defined]
                "filter": f"_metadata.timestamp>={int(since_ms)}",
            },
            headers=await self._auth_headers(),
        )  # type: ignore[attr-defined]
        if r.status_code >= 300:
            raise ConnectorError(f"FortiGate {sub} log query: {self.error(r)}")  # type: ignore[attr-defined]
        results = [x for x in r.json().get("results") or [] if isinstance(x, dict)]
        events = []
        for x in results:
            x = {**x, "_subtype": sub}
            sev = self._fgt_sev(x)
            if not self.keep(sev):
                continue
            ts = cm.to_int((x.get("_metadata") or {}).get("timestamp"))
            when = cm.from_ms(ts) if ts else None
            eid = f"fgt/{x.get('devid')}/{x.get('logid')}/{x.get('eventtime')}/{x.get('sessionid')}"
            events.append(self.event(eid, f"fortigate {sub} log {x.get('logid')}", x, when))
        if len(results) == rows:
            return FetchPage(events, (idx, start + rows))
        return FetchPage(events, (idx + 1, 0) if idx + 1 < len(FGT_SUBTYPES) else None)

    @staticmethod
    def _fgt_sev(x: dict[str, Any]) -> str:
        if x.get("_subtype") == "virus":
            return "high"
        return _sev_word(x.get("crlevel") or x.get("severity"))

    def normalize(self, ev: RawEvent) -> CanonicalAlert:
        x = ev.document
        virus = x.get("_subtype") == "virus"
        ents: list[dict[str, str]] = []
        for k in ("srcip", "dstip"):
            cm.entity(ents, "ip", x.get(k))
        cm.entity(ents, "user", x.get("user"))
        cm.entity(ents, "url", x.get("url"))
        cm.entity(ents, "file_hash", x.get("analyticscksum"))
        name = x.get("virus") if virus else x.get("attack")
        ts = cm.to_int((x.get("_metadata") or {}).get("timestamp"))
        return cm.make_alert(
            ev,
            vendor=self.vendor,
            product=self.product,
            title=f"{name or x.get('msg') or 'UTM event'}: {x.get('srcip')} → {x.get('dstip')} "
            f"({x.get('action')})",
            severity=self._fgt_sev(x),
            source_severity=str(x.get("severity") or x.get("level")),
            time_raw=cm.from_ms(ts).isoformat() if ts else None,
            source_alert_id=x.get("logid"),
            rule_id=str(x.get("attackid") or x.get("virusid") or "")[:64] or None,
            rule_groups=[str(v) for v in [x.get("_subtype"), x.get("action"), x.get("ref")] if v],
            category="malware" if virus else "network",
            signals=["malware_detected"] if virus else [],
            entities=ents,
        )


_ = json
