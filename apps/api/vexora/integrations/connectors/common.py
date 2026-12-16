"""Shared building blocks for SIEM adapters.

``HttpAdapterBase`` gives every on-prem adapter the same transport rules:
certificate pinning enforced before credentials are sent (trust on first use),
optional private CA, no redirects, bounded timeouts, and error messages that
never contain secrets.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import re
import socket
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

import httpx

from vexora.core.security import netguard
from vexora.integrations.connectors import tls
from vexora.integrations.connectors.base import (
    CanonicalAlert,
    CheckResult,
    ConnectorError,
    RawEvent,
)

MAX_RAW_BYTES = 64 * 1024
MITRE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")

# MITRE ATT&CK tactic (structured vendor field) → VEXORA category / routing signals.
TACTIC_CATEGORY = {
    "credential access": "authentication",
    "initial access": "network",
    "execution": "process_execution",
    "persistence": "process_execution",
    "privilege escalation": "process_execution",
    "defense evasion": "process_execution",
    "lateral movement": "lateral_movement",
    "command and control": "network",
    "exfiltration": "data_access",
    "collection": "data_access",
    "discovery": "other",
    "impact": "other",
}
TACTIC_SIGNALS = {
    "lateral movement": "lateral_movement",
    "credential access": "credential_access",
    "exfiltration": "data_exfiltration",
    "command and control": "outbound_c2",
}


def tactic_key(t: str) -> str:
    return re.sub(r"(?<!^)(?=[A-Z])", " ", t.strip()).replace("_", " ").replace("-", " ").lower()


def category_from_tactics(tactics: list[str], default: str = "other") -> str:
    for t in tactics:
        cat = TACTIC_CATEGORY.get(tactic_key(t))
        if cat and cat != "other":
            return cat
    return default


def signals_from_tactics(tactics: list[str]) -> list[str]:
    return list(dict.fromkeys(s for t in tactics if (s := TACTIC_SIGNALS.get(tactic_key(t)))))


def techniques(values: Any) -> list[str]:
    """Valid ATT&CK technique ids from a list, JSON-array string or comma list."""
    if isinstance(values, str):
        s = values.strip()
        if s.startswith("["):
            try:
                values = json.loads(s)
            except ValueError:
                values = []
        else:
            values = [v.strip() for v in s.split(",")]
    out = [str(v).strip().upper() for v in (values or []) if isinstance(v, str | int)]
    return list(dict.fromkeys(v for v in out if MITRE_RE.match(v)))[:20]


def split_list(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(v) for v in value if v not in (None, "")]
    if isinstance(value, str) and value.strip():
        if value.strip().startswith("["):
            try:
                return [str(v) for v in json.loads(value)]
            except ValueError:
                pass
        return [v.strip() for v in value.split(",") if v.strip()]
    return []


def dotted(doc: dict[str, Any], path: str) -> Any:
    """Read a field stored as a literal dotted key, nested objects, or a mix.

    Adapted from AiSOC ``_ecs`` (MIT, see THIRD_PARTY_NOTICES.md): Elastic
    alert documents keep ``kibana.alert.*`` as dotted keys while copied ECS
    fields stay nested.
    """
    if doc.get(path) not in (None, ""):
        return doc[path]
    parts = path.split(".")
    for i in range(len(parts) - 1, 0, -1):
        head, tail = ".".join(parts[:i]), ".".join(parts[i:])
        node = doc.get(head)
        if isinstance(node, dict):
            v = dotted(node, tail)
            if v not in (None, ""):
                return v
    node: Any = doc
    for part in parts:
        if not isinstance(node, dict):
            return None
        node = node.get(part)
    return node if node not in (None, "") else None


def first(doc: dict[str, Any], *keys: str) -> Any:
    """First key carrying a value; ``""`` counts as absent (Splunk renders gaps as "")."""
    for k in keys:
        v = dotted(doc, k)
        if v not in (None, "", [], "-"):
            return v
    return None


def s(value: Any, limit: int = 512) -> str | None:
    if value in (None, "", []):
        return None
    if isinstance(value, list):
        value = value[0] if value else None
        if value is None:
            return None
    return str(value)[:limit]


def parse_iso(raw: Any) -> datetime | None:
    """ISO-8601 with offset (``Z``, ``+07:00``, ``+0700``; >6 fraction digits allowed)."""
    if not raw or not isinstance(raw, str):
        return None
    v = raw.strip().replace("Z", "+00:00")
    m = re.match(r"^(.*[T ]\d{2}:\d{2}:\d{2})(\.\d+)?([+-]\d{2}):?(\d{2})$", v)
    if not m:
        return None
    frac = (m.group(2) or "")[:7]  # '.' + up to 6 digits
    try:
        dt = datetime.fromisoformat(f"{m.group(1)}{frac}{m.group(3)}:{m.group(4)}")
    except ValueError:
        return None
    return dt.astimezone(UTC)


def to_ms(dt: datetime) -> int:
    return int(dt.timestamp() * 1000)


def from_ms(ms: int) -> datetime:
    return datetime.fromtimestamp(ms / 1000, UTC)


def bounded_raw(doc: dict[str, Any], keep: tuple[str, ...] = ()) -> tuple[dict[str, Any], bool]:
    text = json.dumps(doc, default=str)
    if len(text.encode()) <= MAX_RAW_BYTES:
        return doc, False
    return {"_truncated": True, **{k: doc.get(k) for k in keep if k in doc}}, True


def stable_id(*parts: Any) -> str:
    return hashlib.sha256("|".join(str(p) for p in parts).encode()).hexdigest()[:32]


def entity(out: list[dict[str, str]], typ: str, value: Any) -> None:
    v = s(value)
    if v and v not in ("-", "::1", "127.0.0.1") and {"type": typ, "value": v} not in out:
        out.append({"type": typ, "value": v})


def _resolve_failed(exc: object) -> str:
    """Operator-readable message for a host name that does not resolve (DNS, not a block)."""
    return (
        f"connection failed: {exc} from the VEXORA server (DNS, not blocked by VEXORA). "
        "Check the DNS server the VEXORA host and its containers use, or put the IP address "
        "in the URL and the host name under TLS server name."
    )


class HttpAdapterBase:
    """HTTP client with VEXORA's TLS policy (never disables verification)."""

    def __init__(
        self,
        *,
        url: str,
        auth: httpx.Auth | tuple[str, str] | None = None,
        headers: dict[str, str] | None = None,
        ca_pem: str | None = None,
        server_name: str | None = None,
        pinned_sha256: str | None = None,
        timeout: float = 30.0,
        transport: httpx.AsyncBaseTransport | None = None,  # tests only
        internal_networks: str | None = None,
    ) -> None:
        self.url = url.rstrip("/")
        self.internal_networks = [
            ipaddress.ip_network(p, strict=False)
            for p in (internal_networks or "").replace(",", " ").split()
        ]
        self.server_name = server_name
        self.pin = tls.normalize_fingerprint(pinned_sha256)
        self.plain_http = self.url.startswith("http://")
        self._local_checked = transport is not None  # mock transports in tests skip DNS
        self._metadata_checked = transport is not None
        self.tls_mode = (
            "plain"
            if self.plain_http
            else ("ca" if ca_pem else ("pinned" if self.pin else "system"))
        )
        if transport is None:
            inner: httpx.AsyncBaseTransport
            if self.plain_http:
                inner = httpx.AsyncHTTPTransport()
            elif self.pin:
                ctx = tls.build_context(ca_pem, pin_only=not ca_pem)
                inner = tls.PinnedTransport(ctx, self.pin)
            else:
                inner = httpx.AsyncHTTPTransport(verify=tls.build_context(ca_pem))
            # Every connect goes to the address that was vetted (no DNS-rebinding window);
            # Host and TLS server name stay on the configured hostname (or server_name).
            transport = netguard.PinnedTransport(inner, vet=self._vet)
        self._client = httpx.AsyncClient(
            base_url=self.url,
            auth=auth,
            timeout=timeout,
            follow_redirects=False,
            transport=transport,
            headers={
                "Accept": "application/json",
                "User-Agent": "vexora-connector/0.1",
                **(headers or {}),
            },
        )

    async def aclose(self) -> None:
        await self._client.aclose()

    async def _vet(self, host: str, port: int) -> list[Any]:
        """Connect-time check for the pinned transport: never metadata / link-local, and for
        plain http only non-public (or declared internal) addresses."""
        addrs = await netguard.vet_not_metadata(host, port)
        if self.plain_http and any(
            a.is_global and not any(a in n for n in self.internal_networks) for a in addrs
        ):
            raise netguard.UnsafeDestination(
                f"plain http:// is only allowed to a local network address; {host} resolves "
                "to a public address"
            )
        return addrs

    async def _require_local_host(self) -> None:
        """Plain HTTP only to hosts that resolve exclusively to non-public addresses,
        or to networks the administrator declared internal on this connector."""
        host = urlsplit(self.url).hostname or ""
        port = urlsplit(self.url).port or 80
        try:
            infos = await asyncio.get_running_loop().getaddrinfo(
                host, port, type=socket.SOCK_STREAM
            )
        except OSError as exc:
            raise ConnectorError(_resolve_failed(f"cannot resolve {host}")) from exc
        addrs = {ipaddress.ip_address(i[4][0].split("%")[0]) for i in infos}
        public = sorted(
            str(a) for a in addrs if a.is_global and not any(a in n for n in self.internal_networks)
        )
        if not addrs or public:
            raise ConnectorError(
                f"plain http:// is only allowed to a local network address; {host} resolves to "
                f"{', '.join(public)}, which is not a private (RFC 1918) address. If this range "
                "is your internal network, declare it under Advanced → Internal networks "
                "(e.g. 172.32.0.0/16); otherwise use https://."
            )
        self._local_checked = True

    async def request(self, method: str, path: str, **kw: Any) -> httpx.Response:
        if not self._metadata_checked:
            try:  # never the cloud metadata service, whatever the scheme
                await netguard.check_not_metadata(self.url)
            except netguard.ResolveFailed as exc:
                raise ConnectorError(_resolve_failed(exc)) from exc
            except netguard.UnsafeDestination as exc:
                raise ConnectorError(f"connection refused by VEXORA: {exc}") from exc
            self._metadata_checked = True
        if self.plain_http and not self._local_checked:
            await self._require_local_host()
        ext = {"sni_hostname": self.server_name} if self.server_name else None
        try:
            r = await self._client.request(method, path, extensions=ext, **kw)
        except tls.TLSPinMismatch:
            raise
        except netguard.ResolveFailed as exc:  # a DNS problem, not a block
            raise ConnectorError(_resolve_failed(exc)) from exc
        except netguard.UnsafeDestination as exc:  # raised by the pinned transport at connect
            raise ConnectorError(f"connection refused by VEXORA: {exc}") from exc
        except httpx.ConnectError as exc:
            raise ConnectorError(f"connection failed: {exc}") from exc
        except httpx.TimeoutException as exc:
            raise ConnectorError("request timed out") from exc
        except httpx.TransportError as exc:  # e.g. server closed the connection mid-request
            raise ConnectorError(f"connection lost: {type(exc).__name__}: {exc}") from exc
        stream = r.extensions.get("network_stream")
        ssl_obj = stream.get_extra_info("ssl_object") if stream is not None else None
        if ssl_obj is not None and self.pin:
            tls.check_pin(ssl_obj.getpeercert(binary_form=True), self.pin)
        return r

    async def open_check(
        self, checks: list[CheckResult], path: str, *, label: str = "Server reachable", **kw: Any
    ) -> httpx.Response | None:
        """First request of a connection test: records reachable + TLS checks.

        Returns ``None`` (after appending the failing check) when the server
        could not be reached or its certificate was rejected.
        """
        try:
            r = await self.request("GET", path, **kw)
        except (tls.TLSPinMismatch, ConnectorError) as exc:
            if is_tls_error(exc):
                checks.append(
                    CheckResult("tls", "TLS certificate verified", False, tls_failure_detail(exc))
                )
            else:
                checks.append(CheckResult("reachable", label, False, str(exc)[:400]))
            return None
        checks.append(CheckResult("reachable", label, True, self.url))
        checks.append(self.transport_check())
        return r

    def transport_check(self) -> CheckResult:
        if self.plain_http:
            return CheckResult("tls", "Transport", True, self.tls_detail())
        return CheckResult("tls", "TLS certificate verified", True, self.tls_detail())

    def tls_detail(self) -> str:
        return {
            "ca": "chain verified against the configured CA"
            + (f", name '{self.server_name}' matched" if self.server_name else "")
            + (", fingerprint pinned" if self.pin else ""),
            "pinned": f"certificate matches pinned SHA-256 {(self.pin or '')[:16]}… "
            "(trusted on first use; checked before credentials are sent)",
            "system": "chain verified against the system trust store",
            "plain": "plain HTTP, NOT encrypted: the API token travels in clear text on the "
            "local network (host verified to be a private or declared internal address). "
            "Prefer https://.",
        }[self.tls_mode]

    @staticmethod
    def error(r: httpx.Response) -> str:
        reason: Any = None
        try:
            body = r.json()
            if isinstance(body, dict):
                err = body.get("error") or body.get("message") or body.get("messages")
                reason = err.get("reason") if isinstance(err, dict) else err
        except ValueError:
            pass
        return f"HTTP {r.status_code}" + (f": {str(reason)[:300]}" if reason else "")


PRIVILEGED_USERS = {"administrator", "admin", "root"}
CATEGORIES = {
    "authentication",
    "process_execution",
    "network",
    "malware",
    "lateral_movement",
    "data_access",
    "vulnerability",
    "detection_rule",
    "application",
    "other",
}


def make_alert(
    event: RawEvent,
    *,
    vendor: str,
    product: str,
    title: Any,
    severity: str,
    source_severity: str,
    time_raw: Any,
    source_level: int | None = None,
    source_alert_id: Any = None,
    rule_id: Any = None,
    rule_groups: list[str] | None = None,
    category: str = "other",
    signals: list[str] | None = None,
    techniques_: list[str] | None = None,
    tactics: list[str] | None = None,
    entities: list[dict[str, str]] | None = None,
    asset: Any = None,
    raw_keep: tuple[str, ...] = (),
) -> CanonicalAlert:
    """Build a bounded canonical alert; never invents a timestamp silently."""
    raw_time = s(time_raw, 64)
    event_time = parse_iso(raw_time)
    extra: dict[str, Any] = {}
    if event_time is None:
        # Keep the alert but mark the time unreliable instead of pretending it is exact.
        event_time = from_ms(event.time_ms) if event.time_ms else datetime.now(UTC)
        extra["timestamp_reliable"] = False
    raw, truncated = bounded_raw(event.document, raw_keep)
    ents = entities or []
    users = {e["value"].lower().split("\\")[-1].split("@")[0] for e in ents if e["type"] == "user"}
    sig = list(signals or [])
    if users & PRIVILEGED_USERS:
        sig.append("privileged_account")
    return CanonicalAlert(
        source_vendor=vendor,
        source_product=product,
        source_event_id=event.source_event_id[:256],
        source_ref=event.source_ref[:512],
        source_alert_id=s(source_alert_id, 128),
        event_time=event_time,
        event_time_raw=raw_time,
        severity=severity,
        source_severity=(source_severity or "unknown")[:32],
        source_level=source_level,
        title=s(title, 500) or f"{vendor} alert",
        rule_id=s(rule_id, 64),
        rule_groups=[g[:128] for g in (rule_groups or [])][:50],
        category=category if category in CATEGORIES else "other",
        signals=list(dict.fromkeys(sig)),
        mitre_techniques=(techniques_ or [])[:20],
        mitre_tactics=[t[:64] for t in (tactics or [])][:20],
        entities=ents[:50],
        asset=s(asset, 255),
        raw=raw,
        raw_truncated=truncated,
        extra=extra,
    )


def to_int(v: Any) -> int | None:
    try:
        return int(float(v)) if v not in (None, "") else None
    except (TypeError, ValueError):
        return None


async def search_page(
    adapter: HttpAdapterBase,
    *,
    index: str,
    time_field: str,
    tiebreakers: list[str | None],
    since_ms: int,
    token: Any | None,
    size: int,
    filters: list[dict[str, Any]] | None = None,
) -> tuple[list[dict[str, Any]], Any | None]:
    """One page of an OpenSearch/Elasticsearch ``_search`` with ``search_after``.

    ``tiebreakers`` is mutated: when the cluster refuses to sort on a field
    (``_id`` fielddata disabled, missing keyword field) the next candidate is
    tried. ``_doc`` follows AiSOC's paging fix (MIT, see THIRD_PARTY_NOTICES.md).
    """
    while True:
        tb = tiebreakers[0]
        sort: list[dict[str, Any]] = [{time_field: {"order": "asc"}}]
        if tb:
            sort.append({tb: {"order": "asc"}})
        body: dict[str, Any] = {
            "size": size,
            "query": {
                "bool": {
                    "filter": [
                        {"range": {time_field: {"gte": since_ms, "format": "epoch_millis"}}},
                        *(filters or []),
                    ]
                }
            },
            "sort": sort,
            "track_total_hits": False,
        }
        if token and len(token) == len(sort):
            body["search_after"] = token
        r = await adapter.request(
            "POST",
            f"/{index}/_search",
            json=body,
            params={"ignore_unavailable": "true", "allow_no_indices": "true"},
        )
        if (
            r.status_code == 400
            and tb
            and len(tiebreakers) > 1
            and ("fielddata" in r.text.lower() or "sort" in r.text.lower())
        ):
            tiebreakers.pop(0)
            continue
        break
    if r.status_code >= 400:
        raise ConnectorError(f"search failed: {adapter.error(r)}")
    hits = (r.json().get("hits") or {}).get("hits") or []
    nxt = hits[-1].get("sort") if len(hits) == size and hits and hits[-1].get("sort") else None
    return hits, nxt


def tls_failure_detail(exc: Exception) -> str:
    if isinstance(exc, tls.TLSPinMismatch):
        return (
            f"{exc}. Credentials were NOT sent. If the certificate was renewed intentionally, "
            'use "Re-trust certificate".'
        )
    return str(exc)[:400]


def is_tls_error(exc: Exception) -> bool:
    msg = str(exc)
    return (
        isinstance(exc, tls.TLSPinMismatch)
        or "CERTIFICATE_VERIFY_FAILED" in msg
        or "SSL" in msg
        or "certificate" in msg.lower()
    )
