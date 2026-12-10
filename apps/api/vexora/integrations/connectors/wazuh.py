"""Wazuh Indexer (OpenSearch) adapter: read-only alert retrieval."""

from __future__ import annotations

from typing import Any

import httpx

from vexora.integrations.connectors.base import (
    CanonicalAlert,
    CheckResult,
    FetchPage,
    RawEvent,
    TestResult,
)
from vexora.integrations.connectors.common import HttpAdapterBase, search_page
from vexora.integrations.connectors.wazuh_normalize import normalize

DEFAULT_INDEX = "wazuh-alerts-4.x-*"


class WazuhIndexerConnector(HttpAdapterBase):
    vendor = "wazuh"
    product = "wazuh-indexer"

    def __init__(
        self,
        *,
        url: str,
        username: str,
        password: str,
        index_pattern: str = DEFAULT_INDEX,
        time_field: str = "timestamp",
        min_rule_level: int = 0,
        ca_pem: str | None = None,
        server_name: str | None = None,
        pinned_sha256: str | None = None,
        timeout: float = 20.0,
        transport: httpx.AsyncBaseTransport | None = None,  # tests only
    ) -> None:
        super().__init__(
            url=url,
            auth=(username, password),
            ca_pem=ca_pem,
            server_name=server_name,
            pinned_sha256=pinned_sha256,
            timeout=timeout,
            transport=transport,
        )
        self.index = index_pattern
        self.time_field = time_field
        # alerts below this rule.level are filtered in the indexer query (never fetched)
        self.min_rule_level = max(0, min(15, int(min_rule_level)))
        # Tie-breaker for stable search_after pagination; falls back if the
        # cluster forbids sorting on a field (e.g. _id fielddata disabled).
        self._tiebreakers: list[str | None] = ["_id", "id", "_doc", None]

    async def test_connection(self) -> TestResult:
        checks: list[CheckResult] = []
        version: str | None = None

        def fail(key: str, label: str, detail: str) -> TestResult:
            checks.append(CheckResult(key, label, False, detail))
            return TestResult(False, checks, version)

        r = await self.open_check(checks, "/", label="Indexer reachable")
        if r is None:
            return TestResult(False, checks)
        if r.status_code == 401:
            return fail("auth", "Credentials accepted", "HTTP 401: invalid username or password")
        if r.status_code >= 400:
            return fail("auth", "Credentials accepted", self.error(r))
        info = r.json()
        version = str((info.get("version") or {}).get("number") or "") or None
        checks.append(
            CheckResult(
                "auth",
                "Credentials accepted",
                True,
                f"cluster '{info.get('cluster_name', '?')}', OpenSearch {version}",
            )
        )

        who = await self.request("GET", "/_plugins/_security/authinfo")
        if who.status_code == 200:
            w = who.json()
            roles = w.get("roles") or w.get("backend_roles") or []
            privileged = {"all_access", "admin"} & set(roles)
            checks.append(
                CheckResult(
                    "identity",
                    "Least-privilege account",
                    not privileged,
                    f"user '{w.get('user_name')}', roles {roles}"
                    + (
                        "; WARNING: account has administrative roles, use a read-only user"
                        if privileged
                        else ""
                    ),
                )
            )

        label = f"Read access to {self.index}"
        cnt = await self.request("GET", f"/{self.index}/_count")
        if cnt.status_code == 404:
            return fail("read", label, "index pattern matched no index")
        if cnt.status_code >= 400:
            return fail("read", label, self.error(cnt))
        checks.append(
            CheckResult("read", label, True, f"{cnt.json().get('count', 0)} documents visible")
        )
        ok = all(c.ok for c in checks if c.key != "identity")
        return TestResult(ok, checks, version)

    async def fetch_page(self, since_ms: int, token: Any | None, size: int) -> FetchPage:
        hits, nxt = await search_page(
            self,
            index=self.index,
            time_field=self.time_field,
            tiebreakers=self._tiebreakers,
            since_ms=since_ms,
            token=token,
            size=size,
            filters=[{"range": {"rule.level": {"gte": self.min_rule_level}}}]
            if self.min_rule_level > 0
            else None,
        )
        events = []
        for h in hits:
            sort = h.get("sort") or []
            ref = f"{h['_index']}/{h['_id']}"
            events.append(
                RawEvent(
                    source_event_id=ref,
                    source_ref=ref,
                    document=h.get("_source") or {},
                    sort=sort,
                    time_ms=int(sort[0]) if sort and isinstance(sort[0], int | float) else None,
                )
            )
        return FetchPage(events, nxt)

    def normalize(self, event: RawEvent) -> CanonicalAlert:
        return normalize(event, product=self.product, time_field=self.time_field)
