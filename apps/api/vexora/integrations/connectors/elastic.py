"""Elastic Security adapter: read-only retrieval of detection alerts.

Reads the Kibana detection-alert index (``.alerts-security.alerts-<space>``)
through the Elasticsearch ``_search`` API with ``search_after`` paging.
Field handling for dotted ``kibana.alert.*`` keys is adapted from AiSOC's
Elastic connector (MIT, see THIRD_PARTY_NOTICES.md).
"""

from __future__ import annotations

from typing import Any

import httpx

from vexora.integrations.connectors import common as cm
from vexora.integrations.connectors.base import (
    CanonicalAlert,
    CheckResult,
    FetchPage,
    RawEvent,
    TestResult,
)

DEFAULT_INDEX = ".alerts-security.alerts-default"
SEVERITY = {"critical": "critical", "high": "high", "medium": "medium", "low": "low"}


class ElasticSecurityConnector(cm.HttpAdapterBase):
    vendor = "elastic"
    product = "elastic-security"

    def __init__(
        self,
        *,
        url: str,
        username: str | None = None,
        password: str | None = None,
        api_key: str | None = None,
        index_pattern: str = DEFAULT_INDEX,
        time_field: str = "@timestamp",
        min_severity: str = "low",
        ca_pem: str | None = None,
        server_name: str | None = None,
        pinned_sha256: str | None = None,
        timeout: float = 20.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        headers = {"Authorization": f"ApiKey {api_key}"} if api_key else None
        auth = None if api_key else (username or "", password or "")
        super().__init__(
            url=url,
            auth=auth,
            headers=headers,
            ca_pem=ca_pem,
            server_name=server_name,
            pinned_sha256=pinned_sha256,
            timeout=timeout,
            transport=transport,
        )
        self.index = index_pattern
        order = ["low", "medium", "high", "critical"]
        self.allowed_severities = (
            order[order.index(min_severity) :] if min_severity in order else order
        )
        self.time_field = time_field
        self._tiebreakers: list[str | None] = ["kibana.alert.uuid", "_doc", None]

    async def test_connection(self) -> TestResult:
        checks: list[CheckResult] = []
        version: str | None = None

        def fail(key: str, label: str, detail: str) -> TestResult:
            checks.append(CheckResult(key, label, False, detail))
            return TestResult(False, checks, version)

        r = await self.open_check(checks, "/", label="Elasticsearch reachable")
        if r is None:
            return TestResult(False, checks)
        if r.status_code == 401:
            return fail("auth", "Credentials accepted", "HTTP 401: invalid credentials or API key")
        if r.status_code >= 400:
            return fail("auth", "Credentials accepted", self.error(r))
        info = r.json()
        version = str((info.get("version") or {}).get("number") or "") or None
        checks.append(
            CheckResult(
                "auth",
                "Credentials accepted",
                True,
                f"cluster '{info.get('cluster_name', '?')}', Elasticsearch {version}",
            )
        )
        who = await self.request("GET", "/_security/_authenticate")
        if who.status_code == 200:
            w = who.json()
            roles = w.get("roles") or []
            privileged = "superuser" in roles
            checks.append(
                CheckResult(
                    "identity",
                    "Least-privilege account",
                    not privileged,
                    f"user '{w.get('username')}', roles {roles}"
                    + ("; WARNING: superuser account, use a read-only role" if privileged else ""),
                )
            )
        label = f"Read access to {self.index}"
        cnt = await self.request("GET", f"/{self.index}/_count")
        if cnt.status_code == 404:
            return fail(
                "read",
                label,
                "index or alias not found (is Elastic Security enabled for this space?)",
            )
        if cnt.status_code >= 400:
            return fail("read", label, self.error(cnt))
        checks.append(
            CheckResult("read", label, True, f"{cnt.json().get('count', 0)} alerts visible")
        )
        return TestResult(all(c.ok for c in checks if c.key != "identity"), checks, version)

    async def fetch_page(self, since_ms: int, token: Any | None, size: int) -> FetchPage:
        hits, nxt = await cm.search_page(
            self,
            index=self.index,
            time_field=self.time_field,
            tiebreakers=self._tiebreakers,
            since_ms=since_ms,
            token=token,
            size=size,
            filters=None
            if len(self.allowed_severities) == 4
            else [
                {
                    "bool": {
                        "should": [
                            {"terms": {"kibana.alert.severity": self.allowed_severities}},
                            {"terms": {"signal.rule.severity": self.allowed_severities}},
                        ],
                        "minimum_should_match": 1,
                    }
                }
            ],
        )
        events = []
        for h in hits:
            sort = h.get("sort") or []
            events.append(
                RawEvent(
                    source_event_id=f"alert/{h['_id']}",
                    source_ref=f"{h.get('_index', self.index)}/{h['_id']}",
                    document=h.get("_source") or {},
                    sort=sort,
                    time_ms=int(sort[0]) if sort and isinstance(sort[0], int | float) else None,
                )
            )
        return FetchPage(events, nxt)

    def normalize(self, event: RawEvent) -> CanonicalAlert:
        d = event.document
        sev_raw = str(cm.first(d, "kibana.alert.severity", "signal.rule.severity") or "").lower()
        risk = cm.to_int(cm.first(d, "kibana.alert.risk_score", "signal.rule.risk_score"))
        tactics: list[str] = []
        techs: list[str] = []
        for t in cm.first(d, "kibana.alert.rule.threat", "signal.rule.threat") or []:
            if not isinstance(t, dict) or str(t.get("framework", "MITRE ATT&CK")) != "MITRE ATT&CK":
                continue
            if name := (t.get("tactic") or {}).get("name"):
                tactics.append(str(name))
            for tech in t.get("technique") or []:
                techs.append(str(tech.get("id", "")))
                techs.extend(str(st.get("id", "")) for st in tech.get("subtechnique") or [])
        tactics = list(dict.fromkeys(tactics))
        ents: list[dict[str, str]] = []
        cm.entity(ents, "host", cm.dotted(d, "host.name"))
        for p in ("user.name", "user.target.name"):
            cm.entity(ents, "user", cm.dotted(d, p))
        for p in ("source.ip", "destination.ip", "host.ip"):
            cm.entity(ents, "ip", cm.dotted(d, p))
        cm.entity(
            ents, "process", cm.dotted(d, "process.executable") or cm.dotted(d, "process.name")
        )
        cm.entity(
            ents,
            "file_hash",
            cm.dotted(d, "file.hash.sha256") or cm.dotted(d, "process.hash.sha256"),
        )
        cm.entity(ents, "url", cm.dotted(d, "url.full"))
        cm.entity(ents, "domain", cm.dotted(d, "dns.question.name"))
        rule_type = cm.s(cm.first(d, "kibana.alert.rule.type"), 64)
        signals = cm.signals_from_tactics(tactics)
        if rule_type == "threshold" and "credential access" in {cm.tactic_key(t) for t in tactics}:
            signals.append("brute_force")
        return cm.make_alert(
            event,
            vendor=self.vendor,
            product=self.product,
            title=cm.first(d, "kibana.alert.rule.name", "signal.rule.name", "rule.name"),
            severity=SEVERITY.get(
                sev_raw, "informational" if sev_raw in ("info", "informational") else "medium"
            ),
            source_severity=f"{sev_raw or 'unknown'}"
            + (f" (risk {risk})" if risk is not None else ""),
            source_level=risk,
            time_raw=cm.first(d, "kibana.alert.original_time", self.time_field),
            source_alert_id=cm.first(d, "kibana.alert.uuid"),
            rule_id=cm.first(d, "kibana.alert.rule.rule_id", "kibana.alert.rule.uuid"),
            rule_groups=[str(x) for x in cm.first(d, "kibana.alert.rule.tags") or []],
            category=cm.category_from_tactics(tactics, "detection_rule"),
            signals=signals,
            techniques_=cm.techniques(techs),
            tactics=tactics,
            entities=ents,
            asset=cm.dotted(d, "host.name"),
            raw_keep=(
                "@timestamp",
                "kibana.alert.rule.name",
                "kibana.alert.severity",
                "kibana.alert.reason",
            ),
        )
