"""IBM QRadar adapter: read-only offense retrieval via the REST API.

Auth is an authorized-service token (``SEC`` header). Magnitude → severity
mapping and the rule "only type ``offense_source`` when the offense type is
resolved from the appliance, never guessed from stock ids" are adapted from
AiSOC's QRadar connector (MIT, see THIRD_PARTY_NOTICES.md).
"""

from __future__ import annotations

import re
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

# offense_type property names (lower-case, no spaces) → entity type
OFFENSE_SOURCE_TYPES = {
    "sourceip": "ip",
    "destinationip": "ip",
    "sourceipv6": "ip",
    "destinationipv6": "ip",
    "username": "user",
    "hostname": "host",
}
CATEGORY_KEYWORDS = (
    (("brute", "login", "auth", "password", "account"), "authentication"),
    (("malware", "virus", "trojan", "botnet", "ransom"), "malware"),
    (("exploit", "vulnerab"), "vulnerability"),
    (("scan", "recon", "firewall", "dos", "network", "suspicious ip"), "network"),
    (("exfil", "data loss", "policy"), "data_access"),
)


def severity_from_magnitude(m: int | None) -> str:
    if m is None:
        return "medium"
    if m >= 9:
        return "critical"
    if m >= 7:
        return "high"
    if m >= 4:
        return "medium"
    if m >= 2:
        return "low"
    return "informational"


class QRadarConnector(cm.HttpAdapterBase):
    vendor = "qradar"
    product = "qradar-siem"

    def __init__(
        self,
        *,
        url: str,
        token: str,
        api_version: str | None = None,
        min_magnitude: int = 1,
        ca_pem: str | None = None,
        server_name: str | None = None,
        pinned_sha256: str | None = None,
        timeout: float = 30.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        headers = {"SEC": token}
        self.min_magnitude = max(1, min(10, int(min_magnitude)))
        if api_version:
            headers["Version"] = api_version
        super().__init__(
            url=url,
            headers=headers,
            ca_pem=ca_pem,
            server_name=server_name,
            pinned_sha256=pinned_sha256,
            timeout=timeout,
            transport=transport,
        )
        self._types: dict[int, str] | None = None  # offense_type id → entity type

    async def test_connection(self) -> TestResult:
        checks: list[CheckResult] = []
        version: str | None = None

        def fail(key: str, label: str, detail: str) -> TestResult:
            checks.append(CheckResult(key, label, False, detail))
            return TestResult(False, checks, version)

        r = await self.open_check(checks, "/api/system/about", label="QRadar console reachable")
        if r is None:
            return TestResult(False, checks)
        if r.status_code == 401:
            return fail("auth", "Token accepted", "HTTP 401: invalid or revoked SEC token")
        if r.status_code == 403:
            checks.append(
                CheckResult(
                    "auth", "Token accepted", True, "token valid; version not readable (HTTP 403)"
                )
            )
        elif r.status_code >= 400:
            return fail("auth", "Token accepted", self.error(r))
        else:
            info = r.json()
            version = cm.s(
                info.get("external_version")
                or info.get("release_name")
                or info.get("build_version"),
                32,
            )
            checks.append(
                CheckResult(
                    "auth", "Token accepted", True, f"QRadar {version or 'version unknown'}"
                )
            )
        off = await self.request(
            "GET", "/api/siem/offenses", params={"fields": "id"}, headers={"Range": "items=0-0"}
        )
        label = "Read access to offenses"
        if off.status_code in (401, 403):
            return fail(
                "read",
                label,
                f"HTTP {off.status_code}: the token's security profile/role cannot read offenses",
            )
        if off.status_code >= 400:
            return fail("read", label, self.error(off))
        total = off.headers.get("Content-Range", "").rpartition("/")[2] or "?"
        checks.append(CheckResult("read", label, True, f"{total} offenses visible"))
        return TestResult(all(c.ok for c in checks), checks, version)

    async def _offense_types(self) -> dict[int, str]:
        if self._types is None:
            self._types = {}
            r = await self.request(
                "GET", "/api/siem/offense_types", params={"fields": "id,name,property_name"}
            )
            if r.status_code == 200:
                for t in r.json() or []:
                    for key in (t.get("property_name"), t.get("name")):
                        kind = OFFENSE_SOURCE_TYPES.get(re.sub(r"\s+", "", str(key or "")).lower())
                        if kind and isinstance(t.get("id"), int):
                            self._types[t["id"]] = kind
                            break
        return self._types

    async def fetch_page(self, since_ms: int, token: Any | None, size: int) -> FetchPage:
        offset = int(token or 0)
        await self._offense_types()
        r = await self.request(
            "GET",
            "/api/siem/offenses",
            params={
                "filter": f"start_time >= {int(since_ms)}"
                + (f" and magnitude >= {self.min_magnitude}" if self.min_magnitude > 1 else ""),
                "sort": "+start_time",
            },
            headers={"Range": f"items={offset}-{offset + size - 1}"},
        )
        if r.status_code == 416:  # range beyond the result set
            return FetchPage([], None)
        if r.status_code >= 400:
            raise ConnectorError(f"offense query failed: {self.error(r)}")
        rows = r.json() or []
        events = [
            RawEvent(
                source_event_id=f"offense/{o.get('id')}",
                source_ref=f"qradar offense {o.get('id')}",
                document=o,
                sort=[],
                time_ms=cm.to_int(o.get("start_time")),
            )
            for o in rows
            if isinstance(o, dict) and o.get("id") is not None
        ]
        return FetchPage(events, offset + len(rows) if len(rows) == size else None)

    def normalize(self, event: RawEvent) -> CanonicalAlert:
        d = event.document
        magnitude = cm.to_int(d.get("magnitude"))
        categories = [str(c) for c in d.get("categories") or []]
        joined = " ".join(categories).lower()
        category = next(
            (cat for words, cat in CATEGORY_KEYWORDS if any(w in joined for w in words)),
            "detection_rule",
        )
        signals = ["brute_force"] if "brute" in joined else []
        ents: list[dict[str, str]] = []
        type_id = cm.to_int(d.get("offense_type"))  # 0 is a valid id (Source IP)
        kind = (self._types or {}).get(type_id) if type_id is not None else None
        if kind:  # unresolved type → leave untyped rather than guess
            cm.entity(ents, kind, d.get("offense_source"))
        start = cm.to_int(d.get("start_time"))
        title = re.sub(r"\s+", " ", str(d.get("description") or "")).strip()
        return cm.make_alert(
            event,
            vendor=self.vendor,
            product=self.product,
            title=title or f"QRadar offense {d.get('id')}",
            severity=severity_from_magnitude(magnitude),
            source_severity=f"magnitude {magnitude}" if magnitude is not None else "unknown",
            source_level=magnitude,
            time_raw=cm.from_ms(start).isoformat() if start else None,
            source_alert_id=d.get("id"),
            rule_id=None,
            rule_groups=categories,
            category=category,
            signals=signals,
            entities=ents,
            asset=d.get("offense_source") if kind == "host" else None,
            raw_keep=(
                "id",
                "description",
                "magnitude",
                "start_time",
                "offense_source",
                "categories",
                "status",
            ),
        )
