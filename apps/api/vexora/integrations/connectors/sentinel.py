"""Microsoft Sentinel adapter: read-only ``SecurityAlert`` retrieval.

Auth: Microsoft Entra ID client-credentials flow (app registration with the
*Log Analytics Reader* role on the workspace). Query: Log Analytics query API
(``POST /v1/workspaces/{id}/query``). Public cloud endpoints, verified TLS
through the system trust store. Severity mapping and the Log Analytics table
flattening are adapted from AiSOC's Sentinel connector (MIT, see
THIRD_PARTY_NOTICES.md); paging here is keyset-based on
(TimeGenerated, SystemAlertId).
"""

from __future__ import annotations

import json
import time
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

LOGIN = "https://login.microsoftonline.com"
API = "https://api.loganalytics.azure.com"
SCOPE = "https://api.loganalytics.io/.default"
SEVERITY = {
    "informational": "informational",
    "low": "low",
    "medium": "medium",
    "high": "high",
    "critical": "critical",
}
ENTITY_FIELDS = {
    "account": ("user", ("Name",)),
    "host": ("host", ("HostName", "NetBiosName")),
    "ip": ("ip", ("Address",)),
    "url": ("url", ("Url",)),
    "filehash": ("file_hash", ("Value",)),
    "dns": ("domain", ("DomainName",)),
    "process": ("process", ("CommandLine",)),
}


def kql_str(v: str) -> str:
    return "'" + v.replace("\\", "\\\\").replace("'", "\\'") + "'"


def kql_time(raw: str) -> str:
    if not cm.parse_iso(raw):
        raise ConnectorError("unexpected TimeGenerated value from Log Analytics")
    return f"datetime({raw})"


class SentinelConnector(cm.HttpAdapterBase):
    vendor = "microsoft"
    product = "sentinel"

    def __init__(
        self,
        *,
        tenant_id: str,
        client_id: str,
        client_secret: str,
        workspace_id: str,
        min_severity: str = "Informational",
        timeout: float = 60.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        super().__init__(url=API, timeout=timeout, transport=transport)
        self.tenant_id = tenant_id
        self.client_id = client_id
        self._secret = client_secret
        self.workspace_id = workspace_id
        order = ["Informational", "Low", "Medium", "High"]
        self.allowed_severities = (
            order[order.index(min_severity) :] if min_severity in order else order
        )
        self._token: str | None = None
        self._token_exp = 0.0

    async def _access_token(self, force: bool = False) -> str:
        if self._token and not force and time.monotonic() < self._token_exp - 60:
            return self._token
        r = await self.request(
            "POST",
            f"{LOGIN}/{self.tenant_id}/oauth2/v2.0/token",
            data={
                "client_id": self.client_id,
                "client_secret": self._secret,
                "scope": SCOPE,
                "grant_type": "client_credentials",
            },
        )
        if r.status_code >= 400:
            try:
                body = r.json()
                desc = str(body.get("error_description") or body.get("error") or "")
            except ValueError:
                desc = ""
            first_line = desc.splitlines()[0][:300] if desc else ""
            raise ConnectorError(
                f"Entra ID token request failed: HTTP {r.status_code} {first_line}".strip()
            )
        body = r.json()
        self._token = str(body["access_token"])
        self._token_exp = time.monotonic() + float(body.get("expires_in") or 3600)
        return self._token

    async def query(
        self, kql: str, *, timespan: str | None = None, max_rows: int | None = None
    ) -> list[dict[str, Any]]:
        """Read-only Log Analytics query; the API enforces ``timespan`` (ISO 8601)."""
        path = f"/v1/workspaces/{self.workspace_id}/query"
        body: dict[str, Any] = {
            "query": kql if max_rows is None else f"{kql}\n| take {int(max_rows)}"
        }
        if timespan:
            body["timespan"] = timespan
        for attempt in (0, 1):
            tok = await self._access_token(force=attempt == 1)
            r = await self.request(
                "POST", path, json=body, headers={"Authorization": f"Bearer {tok}"}
            )
            if r.status_code != 401:
                break
        if r.status_code == 403:
            raise ConnectorError(
                "HTTP 403: the app registration lacks Log Analytics Reader on this workspace"
            )
        if r.status_code >= 400:
            raise ConnectorError(f"query failed: {self.error(r)}")
        tables = r.json().get("tables") or []
        if not tables:
            return []
        cols = [c.get("name") for c in tables[0].get("columns") or []]
        return [dict(zip(cols, row, strict=False)) for row in tables[0].get("rows") or []]

    async def test_connection(self) -> TestResult:
        checks: list[CheckResult] = []
        try:
            await self._access_token(force=True)
        except ConnectorError as exc:
            msg = str(exc)
            key = (
                "tls"
                if cm.is_tls_error(exc)
                else ("reachable" if "connection failed" in msg or "timed out" in msg else "auth")
            )
            checks.append(
                CheckResult(
                    key,
                    {
                        "tls": "TLS certificate verified",
                        "reachable": "Microsoft Entra ID reachable",
                        "auth": "App credentials accepted",
                    }[key],
                    False,
                    msg[:400],
                )
            )
            return TestResult(False, checks)
        checks.append(CheckResult("tls", "TLS certificate verified", True, self.tls_detail()))
        checks.append(
            CheckResult(
                "auth", "App credentials accepted", True, f"token issued for app {self.client_id}"
            )
        )
        label = "Read access to SecurityAlert"
        try:
            rows = await self.query("SecurityAlert | where TimeGenerated > ago(1d) | count")
        except ConnectorError as exc:
            msg = str(exc)
            if "resolve table" in msg.lower() or "SemanticError" in msg:
                msg += " (SecurityAlert table missing: is Sentinel enabled on this workspace?)"
            checks.append(CheckResult("read", label, False, msg[:400]))
            return TestResult(False, checks)
        count = (rows[0] if rows else {}).get("Count", 0)
        checks.append(CheckResult("read", label, True, f"{count} alerts in the last 24 h"))
        return TestResult(True, checks)

    def _severity_clause(self) -> str:
        if len(self.allowed_severities) == 4:
            return ""
        return (
            " and AlertSeverity in (" + ", ".join(kql_str(s) for s in self.allowed_severities) + ")"
        )

    async def fetch_page(self, since_ms: int, token: Any | None, size: int) -> FetchPage:
        since = datetime.fromtimestamp(since_ms / 1000, UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        where = f"TimeGenerated >= datetime({since})"
        if token:
            t, aid = token
            where = (
                f"(TimeGenerated > {kql_time(t)} or "
                f"(TimeGenerated == {kql_time(t)} and SystemAlertId > {kql_str(aid)}))"
            )
        kql = (
            f"SecurityAlert | where {where}{self._severity_clause()} "
            f"| sort by TimeGenerated asc, SystemAlertId asc "
            f"| take {int(size)}"
        )
        rows = await self.query(kql)
        events = []
        for row in rows:
            aid = str(row.get("SystemAlertId") or "")
            if not aid:
                continue
            dt = cm.parse_iso(row.get("TimeGenerated"))
            events.append(
                RawEvent(
                    source_event_id=f"SecurityAlert/{aid}",
                    source_ref=f"SecurityAlert SystemAlertId={aid}",
                    document=row,
                    sort=[],
                    time_ms=cm.to_ms(dt) if dt else None,
                )
            )
        nxt = None
        if len(rows) == size and rows:
            last = rows[-1]
            nxt = [str(last.get("TimeGenerated")), str(last.get("SystemAlertId"))]
        return FetchPage(events, nxt)

    def normalize(self, event: RawEvent) -> CanonicalAlert:
        d = event.document
        sev = str(d.get("AlertSeverity") or "")
        tactics = cm.split_list(d.get("Tactics"))
        techs = cm.techniques(
            cm.split_list(d.get("Techniques")) + cm.split_list(d.get("SubTechniques"))
        )
        ents: list[dict[str, str]] = []
        try:
            raw_ents = (
                json.loads(d["Entities"])
                if isinstance(d.get("Entities"), str)
                else d.get("Entities") or []
            )
        except ValueError:
            raw_ents = []
        for e in raw_ents if isinstance(raw_ents, list) else []:
            if not isinstance(e, dict):
                continue
            spec = ENTITY_FIELDS.get(str(e.get("Type") or "").lower())
            if spec:
                value = cm.first(e, *spec[1])
                if spec[0] == "user" and value and e.get("UPNSuffix"):
                    value = f"{value}@{e['UPNSuffix']}"
                cm.entity(ents, spec[0], value)
        return cm.make_alert(
            event,
            vendor=self.vendor,
            product=self.product,
            title=d.get("AlertName") or d.get("DisplayName"),
            severity=SEVERITY.get(sev.lower(), "medium"),
            source_severity=sev or "unknown",
            time_raw=d.get("StartTime") or d.get("TimeGenerated"),
            source_alert_id=d.get("VendorOriginalId") or d.get("SystemAlertId"),
            rule_id=d.get("AlertType"),
            rule_groups=[
                x for x in (cm.s(d.get("ProductName"), 128), cm.s(d.get("ProviderName"), 128)) if x
            ],
            category=cm.category_from_tactics(tactics, "detection_rule"),
            signals=cm.signals_from_tactics(tactics),
            techniques_=techs,
            tactics=tactics,
            entities=ents,
            asset=d.get("CompromisedEntity"),
            raw_keep=(
                "TimeGenerated",
                "SystemAlertId",
                "AlertName",
                "AlertSeverity",
                "ProductName",
                "CompromisedEntity",
            ),
        )
