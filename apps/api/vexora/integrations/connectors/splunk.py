"""Splunk Enterprise / Enterprise Security adapter: read-only notable-event retrieval.

Uses the management REST API (port 8089): a blocking search job over the
configured index (``notable`` for Splunk ES), then paged ``/results``.
Urgency mapping, index-token validation, empty-string handling and the
"``host`` is the search head, not the asset" rule are adapted from AiSOC's
Splunk connector (MIT, see THIRD_PARTY_NOTICES.md).
"""

from __future__ import annotations

import json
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

INDEX_RE = re.compile(r"^[A-Za-z0-9_*:\-]+$")
URGENCY = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "informational": "informational",
    "info": "informational",
}
DOMAIN_CATEGORY = {
    "access": "authentication",
    "identity": "authentication",
    "endpoint": "process_execution",
    "network": "network",
    "threat": "malware",
    "audit": "other",
}
SID_RE = re.compile(r"^[A-Za-z0-9_.\-]+$")


class SplunkConnector(cm.HttpAdapterBase):
    vendor = "splunk"
    product = "splunk-es"

    def __init__(
        self,
        *,
        url: str,
        username: str,
        password: str,
        index: str = "notable",
        min_urgency: str = "informational",
        ca_pem: str | None = None,
        server_name: str | None = None,
        pinned_sha256: str | None = None,
        timeout: float = 90.0,  # blocking search jobs can take a while
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        if not INDEX_RE.match(index):
            raise ValueError("invalid Splunk index name")
        super().__init__(
            url=url,
            auth=(username, password),
            ca_pem=ca_pem,
            server_name=server_name,
            pinned_sha256=pinned_sha256,
            timeout=timeout,
            transport=transport,
        )
        self.index = index
        order = ["informational", "low", "medium", "high", "critical"]
        self.allowed_urgencies = (
            order[order.index(min_urgency) :] if min_urgency in order else order
        )

    @staticmethod
    def _content(r: httpx.Response) -> dict[str, Any]:
        entry = (r.json().get("entry") or [{}])[0]
        return entry.get("content") or {}

    async def test_connection(self) -> TestResult:
        checks: list[CheckResult] = []
        version: str | None = None

        def fail(key: str, label: str, detail: str) -> TestResult:
            checks.append(CheckResult(key, label, False, detail))
            return TestResult(False, checks, version)

        r = await self.open_check(
            checks,
            "/services/server/info",
            label="Splunk management port reachable",
            params={"output_mode": "json"},
        )
        if r is None:
            return TestResult(False, checks)
        if r.status_code == 401:
            return fail("auth", "Credentials accepted", "HTTP 401: invalid username or password")
        if r.status_code >= 400:
            return fail("auth", "Credentials accepted", self._splunk_error(r))
        info = self._content(r)
        version = cm.s(info.get("version"), 32)
        checks.append(
            CheckResult(
                "auth",
                "Credentials accepted",
                True,
                f"server '{info.get('serverName', '?')}', Splunk {version}",
            )
        )
        who = await self.request(
            "GET", "/services/authentication/current-context", params={"output_mode": "json"}
        )
        if who.status_code == 200:
            w = self._content(who)
            roles = w.get("roles") or []
            privileged = bool({"admin", "sc_admin"} & set(roles))
            checks.append(
                CheckResult(
                    "identity",
                    "Least-privilege account",
                    not privileged,
                    f"user '{w.get('username')}', roles {roles}"
                    + ("; WARNING: admin role, use a read-only search user" if privileged else ""),
                )
            )
        label = f"Search access to index={self.index}"
        try:
            rows = await self._export(f"search index={self.index} earliest=-24h | stats count")
        except ConnectorError as exc:
            return fail("read", label, str(exc)[:400])
        count = (rows[0] if rows else {}).get("count", "0")
        checks.append(CheckResult("read", label, True, f"{count} events in the last 24 h"))
        return TestResult(all(c.ok for c in checks if c.key != "identity"), checks, version)

    def _splunk_error(self, r: httpx.Response) -> str:
        try:
            msgs = r.json().get("messages") or []
            text = "; ".join(str(m.get("text")) for m in msgs if isinstance(m, dict))
        except ValueError:
            text = ""
        return f"HTTP {r.status_code}" + (f": {text[:300]}" if text else "")

    async def _export(self, search: str, **extra: Any) -> list[dict[str, Any]]:
        r = await self.request(
            "POST",
            "/services/search/jobs/export",
            data={"search": search, "output_mode": "json", **extra},
        )
        if r.status_code >= 400:
            raise ConnectorError(f"search failed: {self._splunk_error(r)}")
        rows = []
        for line in r.text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except ValueError:
                continue
            if isinstance(obj.get("result"), dict):
                rows.append(obj["result"])
            elif obj.get("messages") and any(m.get("type") == "FATAL" for m in obj["messages"]):
                raise ConnectorError(f"search failed: {obj['messages'][0].get('text')}")
        return rows

    def _urgency_clause(self) -> str:
        if len(self.allowed_urgencies) == 5:
            return ""
        return " urgency IN (" + ",".join(f'"{u}"' for u in self.allowed_urgencies) + ")"

    async def fetch_page(self, since_ms: int, token: Any | None, size: int) -> FetchPage:
        if token is None:
            r = await self.request(
                "POST",
                "/services/search/jobs",
                data={
                    "search": f"search index={self.index}{self._urgency_clause()} | sort 0 _time",
                    "earliest_time": f"{since_ms / 1000:.3f}",
                    "latest_time": "now",
                    "exec_mode": "blocking",
                    "output_mode": "json",
                },
            )
            if r.status_code >= 400:
                raise ConnectorError(f"search job failed: {self._splunk_error(r)}")
            sid = str(r.json().get("sid") or "")
            if not SID_RE.match(sid):
                raise ConnectorError("search job returned no usable sid")
            offset = 0
        else:
            sid, offset = token["sid"], int(token["offset"])
        r = await self.request(
            "GET",
            f"/services/search/jobs/{sid}/results",
            params={"output_mode": "json", "count": size, "offset": offset},
        )
        if r.status_code >= 400:
            raise ConnectorError(f"reading results failed: {self._splunk_error(r)}")
        rows = r.json().get("results") or []
        events = []
        for row in rows:
            eid = cm.s(cm.first(row, "event_id"), 200) or (
                f"{row.get('_bkt')}:{row.get('_cd')}"
                if row.get("_cd")
                else cm.stable_id(row.get("_time"), row.get("_raw"), row.get("search_name"))
            )
            dt = cm.parse_iso(row.get("_time"))
            events.append(
                RawEvent(
                    source_event_id=f"{self.index}/{eid}",
                    source_ref=f"index={self.index} event_id={eid}",
                    document=row,
                    sort=[],
                    time_ms=cm.to_ms(dt) if dt else None,
                )
            )
        nxt = {"sid": sid, "offset": offset + len(rows)} if len(rows) == size else None
        return FetchPage(events, nxt)

    def normalize(self, event: RawEvent) -> CanonicalAlert:
        d = event.document
        urgency = str(cm.first(d, "urgency", "severity") or "").lower()
        tactics = cm.split_list(cm.first(d, "annotations.mitre_attack.mitre_tactic"))
        techs = cm.techniques(
            cm.split_list(cm.first(d, "annotations.mitre_attack.mitre_technique_id"))
            or cm.split_list(cm.first(d, "annotations.mitre_attack"))
        )
        ents: list[dict[str, str]] = []
        for k in ("user", "src_user", "dest_user"):
            cm.entity(ents, "user", d.get(k))
        for k in ("src", "src_ip", "dest", "dest_ip"):
            v = cm.s(d.get(k))
            if v and re.match(r"^[0-9a-fA-F:.]+$", v):
                cm.entity(ents, "ip", v)
            elif v:
                cm.entity(ents, "host", v)
        cm.entity(ents, "host", cm.first(d, "dest_host", "dvc", "orig_host"))
        cm.entity(ents, "process", cm.first(d, "process", "process_name"))
        cm.entity(ents, "file_hash", cm.first(d, "file_hash"))
        cm.entity(ents, "url", cm.first(d, "url"))
        domain = str(d.get("security_domain") or "").lower()
        title = cm.first(d, "rule_title", "rule_name", "search_name")
        signals = cm.signals_from_tactics(tactics)
        if re.search(r"(?i)brute.?force", str(cm.first(d, "rule_name", "search_name") or "")):
            signals.append("brute_force")
        return cm.make_alert(
            event,
            vendor=self.vendor,
            product=self.product,
            title=title or "Splunk notable event",
            severity=URGENCY.get(urgency, "medium"),
            source_severity=f"urgency {urgency}" if urgency else "unknown",
            time_raw=d.get("_time"),
            source_alert_id=cm.first(d, "event_id"),
            rule_id=cm.first(d, "rule_id", "savedsearch_name", "search_name"),
            rule_groups=[x for x in [domain, *cm.split_list(d.get("tag"))] if x],
            category=cm.category_from_tactics(
                tactics, DOMAIN_CATEGORY.get(domain, "detection_rule")
            ),
            signals=signals,
            techniques_=techs,
            tactics=tactics,
            entities=ents,
            # `host` on a notable names the search head, not the affected machine.
            asset=cm.first(d, "dest", "dest_host", "dvc", "orig_host"),
            raw_keep=(
                "_time",
                "event_id",
                "search_name",
                "rule_name",
                "urgency",
                "src",
                "dest",
                "user",
            ),
        )
