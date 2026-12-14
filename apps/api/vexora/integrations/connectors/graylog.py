"""Graylog adapter: read-only retrieval of alerts from the Events API (Graylog 4+).

``POST /api/events/search`` with ``filter.alerts = only`` over an absolute time range, paged.
Authentication is an access token (HTTP basic: the token as user, the literal ``token`` as
password). The search endpoint is a POST but only reads; Graylog requires the
``X-Requested-By`` header on every POST.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any

import httpx

from vexora.integrations.connectors import common as cm
from vexora.integrations.connectors.base import (
    CanonicalAlert,
    CheckResult,
    ConnectorError,
    FetchPage,
    RawEvent,
    TestResult,
)

# Graylog event priorities: 1 low, 2 normal, 3 high (4 = critical on newer releases).
PRIORITY = {1: "low", 2: "medium", 3: "high", 4: "critical"}
IP_RE = re.compile(r"^[0-9a-fA-F:.]+$")
CATEGORY_WORDS = (
    (("brute", "login fail", "authentication", "logon"), "authentication"),
    (("malware", "virus", "ransom"), "malware"),
    (("scan", "firewall", "port"), "network"),
    (("exfil",), "exfiltration"),
)


def _iso(ms: int) -> str:
    return datetime.fromtimestamp(ms / 1000, UTC).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


class GraylogConnector(cm.HttpAdapterBase):
    vendor = "graylog"
    product = "graylog"

    def __init__(
        self,
        *,
        url: str,
        token: str,
        min_priority: int = 1,
        ca_pem: str | None = None,
        server_name: str | None = None,
        pinned_sha256: str | None = None,
        timeout: float = 30.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        super().__init__(
            url=url,
            auth=(token, "token"),
            headers={"X-Requested-By": "vexora", "Accept": "application/json"},
            ca_pem=ca_pem,
            server_name=server_name,
            pinned_sha256=pinned_sha256,
            timeout=timeout,
            transport=transport,
        )
        # the Events API has no priority filter: lower-priority events are dropped here
        self.min_priority = max(1, min(4, int(min_priority)))

    async def _search(self, frm: str, to: str, page: int, per_page: int) -> dict[str, Any]:
        r = await self.request(
            "POST",
            "/api/events/search",
            json={
                "query": "",
                "page": page,
                "per_page": per_page,
                "filter": {"alerts": "only", "event_definitions": []},
                "timerange": {"type": "absolute", "from": frm, "to": to},
                "sort_by": "timestamp",
                "sort_direction": "asc",
            },
        )
        if r.status_code >= 400:
            raise ConnectorError(f"event search failed: {self.error(r)}")
        body = r.json()
        return body if isinstance(body, dict) else {}

    async def test_connection(self) -> TestResult:
        checks: list[CheckResult] = []
        r = await self.open_check(checks, "/api/system", label="Graylog API reachable")
        if r is None:
            return TestResult(False, checks)
        if r.status_code == 401:
            checks.append(CheckResult("auth", "Token accepted", False, "HTTP 401: invalid token"))
            return TestResult(False, checks)
        if r.status_code >= 400:
            checks.append(CheckResult("auth", "Token accepted", False, self.error(r)))
            return TestResult(False, checks)
        info = r.json() if isinstance(r.json(), dict) else {}
        version = cm.s(info.get("version"), 32)
        checks.append(CheckResult("auth", "Token accepted", True, f"Graylog {version or '?'}"))
        now = cm.to_ms(datetime.now(UTC))
        try:
            body = await self._search(_iso(now - 86_400_000), _iso(now), 1, 1)
        except ConnectorError as exc:
            checks.append(CheckResult("read", "Read alerts (Events API)", False, str(exc)[:400]))
            return TestResult(False, checks, version)
        checks.append(
            CheckResult(
                "read",
                "Read alerts (Events API)",
                True,
                f"{int(body.get('total_events') or 0)} alerts in the last 24 h",
            )
        )
        return TestResult(True, checks, version)

    async def fetch_page(self, since_ms: int, token: Any | None, size: int) -> FetchPage:
        if token is None:  # freeze the window so paging stays consistent
            token = {"from": _iso(since_ms), "to": _iso(cm.to_ms(datetime.now(UTC))), "page": 1}
        body = await self._search(token["from"], token["to"], int(token["page"]), size)
        events = []
        for row in body.get("events") or []:
            ev = (row or {}).get("event") or {}
            if not ev.get("id"):
                continue
            if (cm.to_int(ev.get("priority")) or 2) < self.min_priority:
                continue
            dt = cm.parse_iso(ev.get("timestamp"))
            events.append(
                RawEvent(
                    source_event_id=f"event/{ev['id']}",
                    source_ref=f"graylog event {ev['id']} ({row.get('index_name') or '?'})",
                    document=ev,
                    sort=[],
                    time_ms=cm.to_ms(dt) if dt else None,
                )
            )
        rows = body.get("events") or []
        nxt = {**token, "page": int(token["page"]) + 1} if len(rows) == size else None
        return FetchPage(events, nxt)

    def normalize(self, event: RawEvent) -> CanonicalAlert:
        d = event.document
        fields = {
            str(k): v
            for k, v in {**(d.get("fields") or {}), **(d.get("group_by_fields") or {})}.items()
        }
        prio = cm.to_int(d.get("priority"))
        msg = re.sub(r"\s+", " ", str(d.get("message") or "")).strip()
        low = msg.lower()
        category = next(
            (c for words, c in CATEGORY_WORDS if any(w in low for w in words)), "detection_rule"
        )
        ents: list[dict[str, str]] = []
        for k, v in fields.items():
            kl = k.lower()
            if "user" in kl:
                cm.entity(ents, "user", v)
            elif kl.endswith(("ip", "_addr", "address")) and IP_RE.match(str(v or "")):
                cm.entity(ents, "ip", v)
            elif kl in ("host", "hostname", "computer", "source_host"):
                cm.entity(ents, "host", v)
        return cm.make_alert(
            event,
            vendor=self.vendor,
            product=self.product,
            title=msg[:300] or "Graylog alert",
            severity=PRIORITY.get(prio or 2, "critical" if (prio or 0) > 4 else "medium"),  # type: ignore[arg-type]
            source_severity=f"priority {prio}" if prio is not None else "unknown",
            source_level=prio,
            time_raw=d.get("timestamp"),
            source_alert_id=d.get("id"),
            rule_id=d.get("event_definition_id"),
            rule_groups=[str(d.get("event_definition_type") or "")]
            if d.get("event_definition_type")
            else [],
            category=category,
            signals=["brute_force"] if "brute" in low else [],
            entities=ents,
            # `source` is the Graylog node unless the definition groups by a host field
            asset=cm.first(fields, "host", "hostname", "computer", "source_host"),
            raw_keep=(
                "id",
                "event_definition_id",
                "timestamp",
                "message",
                "priority",
                "key",
                "fields",
                "group_by_fields",
                "source",
            ),
        )
