"""Threat intelligence source adapters (read-only).

Indicator sources: MISP, OpenCTI, abuse.ch ThreatFox, abuse.ch URLhaus,
AlienVault OTX. Reputation lookups: AbuseIPDB, VirusTotal. Vulnerability
intelligence: CISA KEV, FIRST EPSS, NVD. Every adapter uses VEXORA's transport
rules (verified TLS; certificate pinning for on-prem endpoints). Local data is
sent to a source only where its purpose requires it: CVE ids to EPSS/NVD, and
the observables an administrator opted to have looked up (AbuseIPDB checks,
VirusTotal).
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import ipaddress
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import httpx

from vexora.integrations.connectors import common as cm
from vexora.integrations.connectors.base import CheckResult, ConnectorError, TestResult

HASH_RE = re.compile(r"^[0-9a-f]{32}$|^[0-9a-f]{40}$|^[0-9a-f]{64}$")
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9_-]{1,63}\.)+[a-z]{2,63}$")
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


@dataclass
class IndicatorIn:
    type: str
    key: str
    value: str
    threat: str | None = None
    tags: list[str] = field(default_factory=list)
    confidence: int | None = None
    tlp: str | None = None
    description: str | None = None
    source_ref: str | None = None
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    expires_at: datetime | None = None


def normalize(typ: str, raw: Any) -> tuple[str, str, str] | None:
    """(type, key, value) for a supported indicator, or None to skip it."""
    v = str(raw or "").strip()
    if not v or len(v) > 2048:
        return None
    if typ == "ip":
        host = v
        if v.count(":") == 1 and "." in v:  # ip:port (IPv4)
            host = v.split(":", 1)[0]
        try:
            ip = ipaddress.ip_address(host.strip("[]"))
        except ValueError:
            return None
        return "ip", ip.compressed.lower(), ip.compressed
    if typ == "domain":
        d = v.lower().rstrip(".")
        return ("domain", d, d) if DOMAIN_RE.match(d) else None
    if typ == "url":
        if not re.match(r"^[a-z][a-z0-9+.-]*://", v, re.IGNORECASE):
            return None
        return "url", v.lower()[:1024], v
    if typ == "file_hash":
        h = v.lower()
        return ("file_hash", h, h) if HASH_RE.match(h) else None
    if typ == "email":
        e = v.lower()
        return ("email", e, e) if "@" in e and " " not in e else None
    return None


def parse_time(v: Any) -> datetime | None:
    if v in (None, ""):
        return None
    if isinstance(v, int | float) or (isinstance(v, str) and v.isdigit()):
        try:
            return datetime.fromtimestamp(int(v), UTC)
        except (OverflowError, OSError, ValueError):
            return None
    s = str(v).strip()
    if s.endswith(" UTC"):
        s = s[:-4].replace(" ", "T") + "+00:00"
    if re.match(r"^\d{4}-\d{2}-\d{2}$", s):
        s += "T00:00:00+00:00"
    if re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?$", s):
        s += "+00:00"
    return cm.parse_iso(s)


def _tlp(tags: list[str]) -> str | None:
    for t in tags:
        if t.lower().startswith("tlp:"):
            return t.lower()
    return None


class _Source(cm.HttpAdapterBase):
    """Shared helpers; subclasses implement test_connection and fetch/sync."""

    async def _json(self, method: str, path: str, *, label: str, **kw: Any) -> Any:
        r = await self.request(method, path, **kw)
        if r.status_code in (401, 403):
            raise ConnectorError(
                f"{label}: HTTP {r.status_code} (credentials rejected or not permitted)"
            )
        if r.status_code >= 400:
            raise ConnectorError(f"{label}: {self.error(r)}")
        try:
            return r.json()
        except ValueError as exc:
            raise ConnectorError(f"{label}: response is not JSON") from exc

    async def _probe(
        self, path: str, *, method: str = "GET", label: str, **kw: Any
    ) -> tuple[list[CheckResult], Any]:
        """Reachability + TLS + auth in one request; returns (checks, json) or raises."""
        checks: list[CheckResult] = []
        r = (
            await self.open_check(checks, path, label="Source reachable", **kw)
            if method == "GET"
            else None
        )
        if method != "GET":
            try:
                r = await self.request(method, path, **kw)
                checks += [
                    CheckResult("reachable", "Source reachable", True, self.url),
                    self.transport_check(),
                ]
            except ConnectorError as exc:
                key = "tls" if cm.is_tls_error(exc) else "reachable"
                checks.append(
                    CheckResult(
                        key,
                        "Source reachable" if key == "reachable" else "TLS certificate verified",
                        False,
                        str(exc)[:400],
                    )
                )
                return checks, None
        if r is None:
            return checks, None
        if r.status_code in (401, 403):
            checks.append(
                CheckResult(
                    "auth",
                    label,
                    False,
                    f"HTTP {r.status_code}: credentials rejected or not permitted",
                )
            )
            return checks, None
        if r.status_code >= 400:
            checks.append(CheckResult("auth", label, False, self.error(r)))
            return checks, None
        try:
            body = r.json()
        except ValueError:
            checks.append(CheckResult("auth", label, False, "response is not JSON"))
            return checks, None
        return checks, body


# --------------------------------------------------------------------------- MISP

MISP_TYPES = {
    "ip-src": "ip",
    "ip-dst": "ip",
    "ip-src|port": "ip",
    "ip-dst|port": "ip",
    "domain": "domain",
    "hostname": "domain",
    "domain|ip": "domain",
    "url": "url",
    "md5": "file_hash",
    "sha1": "file_hash",
    "sha256": "file_hash",
    "filename|md5": "file_hash",
    "filename|sha1": "file_hash",
    "filename|sha256": "file_hash",
    "email-src": "email",
    "email-dst": "email",
}


class MISPSource(_Source):
    vendor, product = "misp", "misp"

    def __init__(
        self,
        *,
        url: str,
        api_key: str,
        ca_pem: str | None = None,
        server_name: str | None = None,
        pinned_sha256: str | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        internal_networks: str | None = None,
    ) -> None:
        super().__init__(
            url=url,
            headers={"Authorization": api_key, "Content-Type": "application/json"},
            ca_pem=ca_pem,
            server_name=server_name,
            pinned_sha256=pinned_sha256,
            transport=transport,
            internal_networks=internal_networks,
        )

    async def test_connection(self) -> TestResult:
        checks, body = await self._probe("/servers/getVersion", label="API key accepted")
        if body is None:
            return TestResult(False, checks)
        version = str(body.get("version") or "") or None
        checks.append(CheckResult("auth", "API key accepted", True, f"MISP {version or '?'}"))
        try:
            data = await self._json(
                "POST",
                "/attributes/restSearch",
                label="Read attributes",
                json={"returnFormat": "json", "limit": 1, "to_ids": 1},
            )
            n = len((data.get("response") or {}).get("Attribute") or [])
            checks.append(
                CheckResult("read", "Read IDS attributes", True, f"query ok ({n} sample)")
            )
        except ConnectorError as exc:
            checks.append(CheckResult("read", "Read IDS attributes", False, str(exc)))
        return TestResult(all(c.ok for c in checks), checks, version)

    async def fetch(
        self, since: datetime, token: Any | None
    ) -> tuple[list[IndicatorIn], Any | None]:
        page = int(token or 1)
        body = {
            "returnFormat": "json",
            "to_ids": 1,
            "timestamp": int(since.timestamp()),
            "limit": 500,
            "page": page,
            "type": list(MISP_TYPES),
            "includeEventTags": True,
        }
        data = await self._json("POST", "/attributes/restSearch", label="MISP search", json=body)
        attrs = (data.get("response") or {}).get("Attribute") or []
        out = []
        for a in attrs:
            typ = MISP_TYPES.get(a.get("type", ""))
            val = str(a.get("value") or "")
            if "|" in val:  # composite: domain|ip, filename|hash, ip|port
                left, right = val.split("|", 1)
                val = right if a.get("type", "").startswith("filename|") else left
            n = normalize(typ or "", val)
            if not n:
                continue
            tags = [
                t.get("name", "")
                for t in (a.get("Tag") or []) + ((a.get("Event") or {}).get("Tag") or [])
            ]
            out.append(
                IndicatorIn(
                    *n,
                    threat=cm.s((a.get("Event") or {}).get("info"), 300),
                    tags=[t for t in tags if t][:30],
                    tlp=_tlp(tags),
                    description=cm.s(a.get("comment"), 2000),
                    source_ref=f"attribute/{a.get('uuid') or a.get('id')}",
                    first_seen=parse_time(a.get("first_seen")) or parse_time(a.get("timestamp")),
                    last_seen=parse_time(a.get("last_seen")) or parse_time(a.get("timestamp")),
                )
            )
        return out, (page + 1 if len(attrs) == 500 else None)


# --------------------------------------------------------------------------- OpenCTI

STIX_RE = re.compile(
    r"^\[\s*(ipv4-addr|ipv6-addr|domain-name|url|file|email-addr):"
    r"(value|hashes\.'?(MD5|SHA-1|SHA-256)'?)\s*=\s*'([^']+)'\s*\]$"
)
STIX_TYPES = {
    "ipv4-addr": "ip",
    "ipv6-addr": "ip",
    "domain-name": "domain",
    "url": "url",
    "file": "file_hash",
    "email-addr": "email",
}
OPENCTI_QUERY = """query Indicators($first: Int, $after: ID, $filters: FilterGroup) {
  indicators(first: $first, after: $after, filters: $filters, orderBy: updated_at, orderMode: asc) {
    edges { node { id standard_id name description pattern pattern_type valid_until confidence
      created updated_at objectLabel { value } objectMarking { definition } } }
    pageInfo { endCursor hasNextPage }
  }
}"""


class OpenCTISource(_Source):
    vendor, product = "opencti", "opencti"

    def __init__(
        self,
        *,
        url: str,
        api_token: str,
        ca_pem: str | None = None,
        server_name: str | None = None,
        pinned_sha256: str | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        internal_networks: str | None = None,
    ) -> None:
        super().__init__(
            url=url,
            headers={"Authorization": f"Bearer {api_token}", "Content-Type": "application/json"},
            ca_pem=ca_pem,
            server_name=server_name,
            pinned_sha256=pinned_sha256,
            transport=transport,
            internal_networks=internal_networks,
        )

    async def _gql(self, query: str, variables: dict[str, Any] | None = None) -> dict[str, Any]:
        data = await self._json(
            "POST",
            "/graphql",
            label="OpenCTI GraphQL",
            json={"query": query, "variables": variables or {}},
        )
        if data.get("errors"):
            raise ConnectorError(f"OpenCTI GraphQL: {str(data['errors'][0].get('message'))[:300]}")
        return data.get("data") or {}

    async def test_connection(self) -> TestResult:
        checks, body = await self._probe(
            "/graphql",
            method="POST",
            label="API token accepted",
            json={"query": "query { about { version } }"},
        )
        if body is None:
            return TestResult(False, checks)
        if body.get("errors"):
            checks.append(
                CheckResult(
                    "auth", "API token accepted", False, str(body["errors"][0].get("message"))[:300]
                )
            )
            return TestResult(False, checks)
        version = cm.s(((body.get("data") or {}).get("about") or {}).get("version"), 32)
        checks.append(CheckResult("auth", "API token accepted", True, f"OpenCTI {version or '?'}"))
        try:
            await self._gql(OPENCTI_QUERY, {"first": 1})
            checks.append(CheckResult("read", "Read indicators", True, "query ok"))
        except ConnectorError as exc:
            checks.append(CheckResult("read", "Read indicators", False, str(exc)))
        return TestResult(all(c.ok for c in checks), checks, version)

    async def fetch(
        self, since: datetime, token: Any | None
    ) -> tuple[list[IndicatorIn], Any | None]:
        filters = {
            "mode": "and",
            "filterGroups": [],
            "filters": [
                {
                    "key": "updated_at",
                    "values": [since.isoformat()],
                    "operator": "gt",
                    "mode": "or",
                },
                {"key": "pattern_type", "values": ["stix"], "operator": "eq", "mode": "or"},
            ],
        }
        data = await self._gql(OPENCTI_QUERY, {"first": 500, "after": token, "filters": filters})
        conn = data.get("indicators") or {}
        out = []
        for edge in conn.get("edges") or []:
            node = edge.get("node") or {}
            m = STIX_RE.match((node.get("pattern") or "").strip())
            if not m:
                continue  # only simple single-observable patterns are matched
            n = normalize(STIX_TYPES[m.group(1)], m.group(4))
            if not n:
                continue
            labels = [lbl.get("value", "") for lbl in node.get("objectLabel") or []]
            markings = [mk.get("definition", "") for mk in node.get("objectMarking") or []]
            out.append(
                IndicatorIn(
                    *n,
                    threat=cm.s(node.get("name"), 300),
                    tags=[x for x in labels if x][:30],
                    confidence=cm.to_int(node.get("confidence")),
                    tlp=_tlp(markings),
                    description=cm.s(node.get("description"), 2000),
                    source_ref=node.get("standard_id") or node.get("id"),
                    first_seen=parse_time(node.get("created")),
                    last_seen=parse_time(node.get("updated_at")),
                    expires_at=parse_time(node.get("valid_until")),
                )
            )
        info = conn.get("pageInfo") or {}
        return out, (info.get("endCursor") if info.get("hasNextPage") else None)


# --------------------------------------------------------------------------- abuse.ch

THREATFOX_TYPES = {
    "ip:port": "ip",
    "domain": "domain",
    "url": "url",
    "md5_hash": "file_hash",
    "sha1_hash": "file_hash",
    "sha256_hash": "file_hash",
}


class ThreatFoxSource(_Source):
    vendor, product = "abusech", "threatfox"
    API = "https://threatfox-api.abuse.ch"

    def __init__(self, *, auth_key: str, transport: httpx.AsyncBaseTransport | None = None) -> None:
        super().__init__(url=self.API, headers={"Auth-Key": auth_key}, transport=transport)

    async def _query(self, days: int) -> dict[str, Any]:
        data = await self._json(
            "POST", "/api/v1/", label="ThreatFox", json={"query": "get_iocs", "days": days}
        )
        status = data.get("query_status")
        if status not in ("ok", "no_result"):
            raise ConnectorError(f"ThreatFox: {status}")
        return data

    async def test_connection(self) -> TestResult:
        checks, body = await self._probe(
            "/api/v1/",
            method="POST",
            label="Auth-Key accepted",
            json={"query": "get_iocs", "days": 1},
        )
        if body is None:
            return TestResult(False, checks)
        ok = body.get("query_status") in ("ok", "no_result")
        checks.append(
            CheckResult(
                "auth",
                "Auth-Key accepted",
                ok,
                f"{len(body.get('data') or [])} IOCs in the last day"
                if ok
                else f"query_status: {body.get('query_status')}",
            )
        )
        return TestResult(ok, checks)

    async def fetch(
        self, since: datetime, token: Any | None
    ) -> tuple[list[IndicatorIn], Any | None]:
        hours = (datetime.now(UTC) - since).total_seconds() / 3600
        data = await self._query(max(1, min(7, int(hours // 24) + 1)))
        out = []
        for i in data.get("data") or []:
            n = normalize(THREATFOX_TYPES.get(i.get("ioc_type", ""), ""), i.get("ioc"))
            if not n:
                continue
            first = parse_time(i.get("first_seen"))
            if first and first < since:
                continue
            threat = " · ".join(x for x in (i.get("malware_printable"), i.get("threat_type")) if x)
            out.append(
                IndicatorIn(
                    *n,
                    threat=threat[:300] or None,
                    tags=[str(t) for t in (i.get("tags") or [])][:30],
                    confidence=cm.to_int(i.get("confidence_level")),
                    tlp="tlp:clear",
                    description=cm.s(i.get("threat_type_desc"), 2000),
                    source_ref=f"threatfox/{i.get('id')}",
                    first_seen=first,
                    last_seen=parse_time(i.get("last_seen")) or first,
                )
            )
        return out, None


class URLhausSource(_Source):
    vendor, product = "abusech", "urlhaus"
    API = "https://urlhaus-api.abuse.ch"

    def __init__(self, *, auth_key: str, transport: httpx.AsyncBaseTransport | None = None) -> None:
        super().__init__(url=self.API, headers={"Auth-Key": auth_key}, transport=transport)

    async def test_connection(self) -> TestResult:
        checks, body = await self._probe(
            "/v1/urls/recent/limit/1/", method="POST", label="Auth-Key accepted"
        )
        if body is None:
            return TestResult(False, checks)
        ok = body.get("query_status") in ("ok", "no_results")
        checks.append(
            CheckResult(
                "auth",
                "Auth-Key accepted",
                ok,
                "recent URL feed readable" if ok else f"query_status: {body.get('query_status')}",
            )
        )
        return TestResult(ok, checks)

    async def fetch(
        self, since: datetime, token: Any | None
    ) -> tuple[list[IndicatorIn], Any | None]:
        data = await self._json("POST", "/v1/urls/recent/limit/1000/", label="URLhaus")
        if data.get("query_status") not in ("ok", "no_results"):
            raise ConnectorError(f"URLhaus: {data.get('query_status')}")
        out = []
        for u in data.get("urls") or []:
            n = normalize("url", u.get("url"))
            added = parse_time(u.get("date_added"))
            if not n or (added and added < since):
                continue
            out.append(
                IndicatorIn(
                    *n,
                    threat=cm.s(u.get("threat"), 300),
                    tags=[str(t) for t in (u.get("tags") or [])][:30],
                    tlp="tlp:clear",
                    description=f"URL status: {u.get('url_status')}",
                    source_ref=cm.s(u.get("urlhaus_reference"), 512) or f"urlhaus/{u.get('id')}",
                    first_seen=added,
                    last_seen=added,
                )
            )
        return out, None


# --------------------------------------------------------------------------- AlienVault OTX

OTX_TYPES = {
    "IPv4": "ip",
    "IPv6": "ip",
    "domain": "domain",
    "hostname": "domain",
    "URL": "url",
    "FileHash-MD5": "file_hash",
    "FileHash-SHA1": "file_hash",
    "FileHash-SHA256": "file_hash",
    "email": "email",
}


class OTXSource(_Source):
    vendor, product = "alienvault", "otx"
    API = "https://otx.alienvault.com"

    def __init__(self, *, api_key: str, transport: httpx.AsyncBaseTransport | None = None) -> None:
        super().__init__(url=self.API, headers={"X-OTX-API-KEY": api_key}, transport=transport)

    async def test_connection(self) -> TestResult:
        checks, body = await self._probe("/api/v1/users/me", label="API key accepted")
        if body is None:
            return TestResult(False, checks)
        checks.append(
            CheckResult("auth", "API key accepted", True, f"user '{body.get('username', '?')}'")
        )
        return TestResult(True, checks)

    async def fetch(
        self, since: datetime, token: Any | None
    ) -> tuple[list[IndicatorIn], Any | None]:
        page = int(token or 1)
        data = await self._json(
            "GET",
            "/api/v1/pulses/subscribed",
            label="OTX pulses",
            params={
                "modified_since": since.strftime("%Y-%m-%dT%H:%M:%S"),
                "limit": 20,
                "page": page,
            },
        )
        out = []
        for pulse in data.get("results") or []:
            tags = [str(t) for t in pulse.get("tags") or []][:30]
            for ind in pulse.get("indicators") or []:
                n = normalize(OTX_TYPES.get(ind.get("type", ""), ""), ind.get("indicator"))
                if not n:
                    continue
                out.append(
                    IndicatorIn(
                        *n,
                        threat=cm.s(pulse.get("name"), 300),
                        tags=tags,
                        tlp=f"tlp:{pulse['tlp']}" if pulse.get("tlp") else None,
                        description=cm.s(ind.get("description") or pulse.get("description"), 2000),
                        source_ref=f"pulse/{pulse.get('id')}/{ind.get('id')}",
                        first_seen=parse_time(ind.get("created")),
                        last_seen=parse_time(pulse.get("modified")),
                        expires_at=parse_time(ind.get("expiration")),
                    )
                )
        return out, (page + 1 if data.get("next") else None)


# ------------------------------------------------------------------ vulnerability intelligence


class CisaKevSource(_Source):
    vendor, product = "cisa", "kev"
    FEED = "https://www.cisa.gov"
    PATH = "/sites/default/files/feeds/known_exploited_vulnerabilities.json"

    def __init__(self, *, transport: httpx.AsyncBaseTransport | None = None) -> None:
        super().__init__(url=self.FEED, transport=transport, timeout=60.0)

    async def test_connection(self) -> TestResult:
        checks, body = await self._probe(self.PATH, label="Feed readable")
        if body is None:
            return TestResult(False, checks)
        n = len(body.get("vulnerabilities") or [])
        checks.append(
            CheckResult(
                "read",
                "Feed readable",
                n > 0,
                f"catalog {body.get('catalogVersion', '?')}: {n} vulnerabilities",
            )
        )
        return TestResult(n > 0, checks, cm.s(body.get("catalogVersion"), 32))

    async def catalog(self) -> list[dict[str, Any]]:
        data = await self._json("GET", self.PATH, label="CISA KEV")
        return [
            v for v in data.get("vulnerabilities") or [] if CVE_RE.match(str(v.get("cveID", "")))
        ]


class EpssSource(_Source):
    vendor, product = "first", "epss"
    API = "https://api.first.org"

    def __init__(self, *, transport: httpx.AsyncBaseTransport | None = None) -> None:
        super().__init__(url=self.API, transport=transport)

    async def test_connection(self) -> TestResult:
        checks, body = await self._probe(
            "/data/v1/epss", label="API readable", params={"cve": "CVE-2021-44228"}
        )
        if body is None:
            return TestResult(False, checks)
        ok = bool(body.get("data"))
        checks.append(
            CheckResult(
                "read",
                "API readable",
                ok,
                "EPSS score returned for a public test CVE" if ok else "no data returned",
            )
        )
        return TestResult(ok, checks)

    async def scores(self, cves: list[str]) -> list[dict[str, Any]]:
        """Only the CVE ids are sent (no host or asset information)."""
        out: list[dict[str, Any]] = []
        for i in range(0, len(cves), 100):
            batch = [c for c in cves[i : i + 100] if CVE_RE.match(c)]
            if not batch:
                continue
            data = await self._json(
                "GET", "/data/v1/epss", label="EPSS", params={"cve": ",".join(batch), "limit": 100}
            )
            out += data.get("data") or []
        return out


# ------------------------------------------------------------------ NVD (NIST)


def _nvd_metrics(
    metrics: dict[str, Any],
) -> tuple[float | None, str | None, str | None, str | None]:
    """(score, version, vector, severity).

    Prefers CVSS 3.1 > 4.0 > 3.0 > 2.0, and NVD's own (Primary) entry within a version.
    """
    for key in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if not entries:
            continue
        m = next((e for e in entries if e.get("type") == "Primary"), entries[0])
        d = m.get("cvssData") or {}
        sev = d.get("baseSeverity") or m.get("baseSeverity")
        score = d.get("baseScore")
        return (
            float(score) if isinstance(score, int | float) else None,
            cm.s(d.get("version"), 8),
            cm.s(d.get("vectorString"), 200),
            cm.s(sev, 16),
        )
    return None, None, None, None


def parse_nvd(item: dict[str, Any]) -> dict[str, Any] | None:
    c = item.get("cve") or {}
    cve = str(c.get("id") or "").upper()
    if not CVE_RE.match(cve):
        return None
    score, version, vector, sev = _nvd_metrics(c.get("metrics") or {})
    desc = next(
        (d.get("value") for d in c.get("descriptions") or [] if d.get("lang") == "en"), None
    )
    cwe = sorted(
        {
            d.get("value")
            for w in c.get("weaknesses") or []
            for d in w.get("description") or []
            if str(d.get("value", "")).startswith("CWE-")
        }
    )
    return {
        "cve": cve,
        "nvd_cvss_score": score,
        "nvd_cvss_version": version,
        "nvd_cvss_vector": vector,
        "nvd_severity": (sev or "").lower() or None,
        "nvd_cwe": cwe[:10],
        "nvd_description": (desc or "")[:8000] or None,
        "nvd_status": cm.s(c.get("vulnStatus"), 32),
        "nvd_published": parse_time(c.get("published")),
        "nvd_last_modified": parse_time(c.get("lastModified")),
        "nvd_references": [r.get("url") for r in (c.get("references") or [])[:20] if r.get("url")],
    }


class NvdSource(_Source):
    vendor, product = "nist", "nvd"
    API = "https://services.nvd.nist.gov"
    PATH = "/rest/json/cves/2.0"

    def __init__(
        self,
        *,
        api_key: str | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        delay: float | None = None,
    ) -> None:
        super().__init__(
            url=self.API,
            headers={"apiKey": api_key} if api_key else None,
            transport=transport,
            timeout=60.0,
        )
        self.has_key = bool(api_key)
        # NVD public limits: 5 requests / 30 s without a key, 50 / 30 s with one.
        self.delay = delay if delay is not None else (0.7 if api_key else 6.5)
        self._last = 0.0

    async def _get(self, params: dict[str, Any]) -> dict[str, Any]:
        wait = self._last + self.delay - asyncio.get_running_loop().time()
        if wait > 0:
            await asyncio.sleep(wait)
        try:
            return await self._json("GET", self.PATH, label="NVD", params=params)  # type: ignore[no-any-return]
        finally:
            self._last = asyncio.get_running_loop().time()

    async def test_connection(self) -> TestResult:
        checks, body = await self._probe(
            self.PATH, label="API readable", params={"cveId": "CVE-2021-44228"}
        )
        if body is None:
            return TestResult(False, checks)
        ok = bool(body.get("vulnerabilities"))
        checks.append(
            CheckResult(
                "read",
                "API readable",
                ok,
                (
                    "API key accepted (50 requests / 30 s)"
                    if self.has_key
                    else "no API key: limited to 5 requests / 30 s, enrichment is slow"
                )
                if ok
                else "no data returned",
            )
        )
        return TestResult(ok, checks)

    async def by_cve(self, cve: str) -> dict[str, Any] | None:
        data = await self._get({"cveId": cve})
        items = data.get("vulnerabilities") or []
        return parse_nvd(items[0]) if items else None

    async def modified(
        self, start: datetime, end: datetime, start_index: int = 0
    ) -> tuple[list[dict[str, Any]], int | None]:
        """CVE records modified in [start, end] (NVD allows at most 120 days per request)."""
        fmt = "%Y-%m-%dT%H:%M:%S.000+00:00"
        data = await self._get(
            {
                "lastModStartDate": start.strftime(fmt),
                "lastModEndDate": end.strftime(fmt),
                "resultsPerPage": 2000,
                "startIndex": start_index,
            }
        )
        items = [r for i in data.get("vulnerabilities") or [] if (r := parse_nvd(i))]
        nxt = start_index + int(data.get("resultsPerPage") or 0)
        return items, (nxt if nxt < int(data.get("totalResults") or 0) else None)


# ------------------------------------------------------------------ AbuseIPDB


class AbuseIPDBSource(_Source):
    vendor, product = "abuseipdb", "abuseipdb"
    API = "https://api.abuseipdb.com"

    def __init__(self, *, api_key: str, transport: httpx.AsyncBaseTransport | None = None) -> None:
        super().__init__(url=self.API, headers={"Key": api_key}, transport=transport)

    async def test_connection(self) -> TestResult:
        # Checks a well-known public resolver (no customer data); costs one daily check.
        checks, body = await self._probe(
            "/api/v2/check",
            label="API key accepted",
            params={"ipAddress": "8.8.8.8", "maxAgeInDays": 1},
        )
        if body is None:
            return TestResult(False, checks)
        ok = "data" in body
        checks.append(
            CheckResult(
                "auth",
                "API key accepted",
                ok,
                "check endpoint readable" if ok else str(body.get("errors"))[:200],
            )
        )
        return TestResult(ok, checks)

    async def blacklist(self, min_confidence: int) -> list[IndicatorIn]:
        data = await self._json(
            "GET",
            "/api/v2/blacklist",
            label="AbuseIPDB blacklist",
            params={"confidenceMinimum": min_confidence, "limit": 10000},
        )
        out = []
        for row in data.get("data") or []:
            n = normalize("ip", row.get("ipAddress"))
            if not n:
                continue
            last = parse_time(row.get("lastReportedAt"))
            out.append(
                IndicatorIn(
                    *n,
                    threat=f"AbuseIPDB blacklist (confidence {row.get('abuseConfidenceScore')})",
                    confidence=cm.to_int(row.get("abuseConfidenceScore")),
                    tlp="tlp:clear",
                    source_ref=f"abuseipdb/{n[1]}",
                    first_seen=last,
                    last_seen=last,
                )
            )
        return out

    async def check(self, ip: str) -> dict[str, Any]:
        data = await self._json(
            "GET",
            "/api/v2/check",
            label="AbuseIPDB check",
            params={"ipAddress": ip, "maxAgeInDays": 90},
        )
        return data.get("data") or {}


# ------------------------------------------------------------------ VirusTotal


class VTQuotaExceeded(Exception):
    """VirusTotal answered 429: the key's per-minute or daily quota is used up."""


VT_PATHS = {
    "ip": "ip_addresses",
    "domain": "domains",
    "url": "urls",
    "file_hash": "files",
}


def vt_object_id(typ: str, value: str) -> str:
    """Path id of an observable in API v3 (URLs: unpadded url-safe base64 of the URL)."""
    if typ == "url":
        return base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")
    return value


def vt_gui_url(typ: str, value: str) -> str:
    kind = {"ip": "ip-address", "domain": "domain", "file_hash": "file"}.get(typ)
    if kind is None:  # URL reports are addressed by the SHA-256 of the URL
        return f"https://www.virustotal.com/gui/url/{hashlib.sha256(value.encode()).hexdigest()}"
    return f"https://www.virustotal.com/gui/{kind}/{value}"


def parse_vt(typ: str, body: dict[str, Any]) -> dict[str, Any]:
    """The fields VEXORA keeps from an API v3 object report."""
    a = (body.get("data") or {}).get("attributes") or {}
    stats = a.get("last_analysis_stats") or {}
    label = ((a.get("popular_threat_classification") or {}).get("suggested_threat_label")) or None
    owner = a.get("as_owner") or a.get("registrar") or a.get("meaningful_name") or None
    return {
        "found": True,
        "malicious": cm.to_int(stats.get("malicious")) or 0,
        "suspicious": cm.to_int(stats.get("suspicious")) or 0,
        "harmless": cm.to_int(stats.get("harmless")) or 0,
        "undetected": cm.to_int(stats.get("undetected")) or 0,
        "reputation": cm.to_int(a.get("reputation")),
        "label": (str(label)[:255] if label else None),
        "tags": [str(t)[:64] for t in (a.get("tags") or [])][:20],
        "country": (str(a.get("country"))[:8] if a.get("country") else None),
        "owner": (str(owner)[:255] if owner else None),
        "last_analysis_at": parse_time(a.get("last_analysis_date")),
    }


class VirusTotalSource(_Source):
    """VirusTotal API v3 lookups of observables (IP, domain, URL, file hash).

    VirusTotal has no free indicator feed: this source only looks up values VEXORA has
    already seen in alerts, so every lookup sends that value to VirusTotal.
    """

    vendor, product = "virustotal", "virustotal"
    API = "https://www.virustotal.com"

    def __init__(self, *, api_key: str, transport: httpx.AsyncBaseTransport | None = None) -> None:
        super().__init__(
            url=self.API,
            headers={"x-apikey": api_key, "Accept": "application/json"},
            transport=transport,
        )

    async def test_connection(self) -> TestResult:
        # Looks up a well-known public resolver (no customer data); costs one request.
        checks, body = await self._probe("/api/v3/ip_addresses/8.8.8.8", label="API key accepted")
        if body is None:
            return TestResult(False, checks)
        ok = isinstance(body, dict) and "data" in body
        checks.append(
            CheckResult(
                "auth",
                "API key accepted",
                ok,
                "lookup endpoint readable" if ok else str(body.get("error"))[:200],
            )
        )
        return TestResult(ok, checks)

    async def lookup(self, typ: str, value: str) -> dict[str, Any]:
        """Report for one observable; ``{"found": False}`` when VirusTotal does not know it."""
        path = f"/api/v3/{VT_PATHS[typ]}/{vt_object_id(typ, value)}"
        r = await self.request("GET", path)
        if r.status_code == 404:
            return {"found": False}
        if r.status_code == 429:
            raise VTQuotaExceeded("VirusTotal quota exceeded")
        if r.status_code in (401, 403):
            raise ConnectorError(
                f"VirusTotal lookup: HTTP {r.status_code} (API key rejected or not permitted)"
            )
        if r.status_code >= 400:
            raise ConnectorError(f"VirusTotal lookup: {self.error(r)}")
        try:
            return parse_vt(typ, r.json())
        except ValueError as exc:
            raise ConnectorError("VirusTotal lookup: response is not JSON") from exc
