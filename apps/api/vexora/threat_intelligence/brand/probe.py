"""Network checks for a lookalike domain: DNS, the web site, registration data and CT logs.

Safety: the domains are attacker-controlled. Nothing is fetched from an address that is not
globally routable (no probing of internal networks through a lookalike that resolves to
10.x or 127.x), redirects are followed by hand with the same check, TLS is always verified
(a bad certificate is reported, never bypassed) and every response body is capped.

Each hop is resolved once (A and AAAA, through getaddrinfo), refused unless every address is
global, and the connection then goes to that vetted address: the URL carries the IP while the
Host header and the TLS server name (SNI and certificate verification) stay bound to the
hostname. A DNS answer that changes between the check and the connect (rebinding) or an
internal AAAA record therefore cannot steer the request.
"""

from __future__ import annotations

import asyncio
import html
import ipaddress
import json
import re
import socket
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urljoin, urlsplit

import dns.asyncresolver
import dns.exception
import dns.resolver
import httpx

from vexora.core.security import netguard

UA = "Mozilla/5.0 (compatible; VEXORA-BrandMonitor/1.0)"
BODY_CAP = 128 * 1024
CT_CAP = 8 * 1024 * 1024
MAX_HOPS = 4
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
PARKED = (
    "domain is for sale", "buy this domain", "this domain may be for sale", "domain for sale",
    "parked free", "parkingcrew", "sedoparking", "sedo.com", "bodis.com", "dan.com",
    "afternic", "hugedomains", "domain parking", "is parked", "parked domain",
    "domain has expired", "related searches", "this web page is parked",
)  # fmt: skip
DATE_KEYS = (
    "creation date", "created on", "created", "registered on", "registration time",
    "domain registration date", "registered",
)  # fmt: skip
EXPIRY_KEYS = ("registry expiry date", "expiration date", "expires on", "expiry date", "expires")


class ProbeError(Exception):
    pass


def _resolver() -> dns.asyncresolver.Resolver:
    r = dns.asyncresolver.Resolver()
    r.lifetime = 4.0
    r.timeout = 2.0
    return r


async def _query(r: dns.asyncresolver.Resolver, name: str, rtype: str) -> list[str] | None:
    """Records, [] when the name exists without that type, None for NXDOMAIN."""
    try:
        ans = await r.resolve(name, rtype)
    except dns.resolver.NXDOMAIN:
        return None
    except (dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        return []
    except dns.exception.Timeout:
        return []
    out = []
    for rd in ans:
        if rtype == "MX":
            out.append(str(rd.exchange).rstrip("."))  # type: ignore[attr-defined]
        else:
            out.append(rd.to_text().rstrip("."))
    return sorted(set(out))[:10]


async def dns_info(domain: str, r: dns.asyncresolver.Resolver | None = None) -> dict[str, Any]:
    """registered (False only on NXDOMAIN for every record type), A, MX and NS records."""
    r = r or _resolver()
    ns, a, mx = await asyncio.gather(
        _query(r, domain, "NS"), _query(r, domain, "A"), _query(r, domain, "MX")
    )
    if ns is None and a is None:
        return {"registered": False, "a": [], "mx": [], "ns": []}
    return {"registered": True, "a": a or [], "mx": mx or [], "ns": ns or []}


def public(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def _title(body: str) -> str | None:
    m = TITLE_RE.search(body)
    if not m:
        return None
    t = re.sub(r"\s+", " ", html.unescape(m.group(1))).strip()
    return t[:300] or None


async def _addresses(host: str, port: int) -> list[str]:
    """Every address the system resolver gives for host (A and AAAA)."""
    infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return [str(i[4][0]).split("%")[0] for i in infos]


async def vet_host(host: str, port: int) -> str | None:
    """The address to connect to, or None when any address of host is not global.

    Raises ProbeError when the name does not resolve.
    """
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        return str(ip) if ip.is_global else None
    try:
        addrs = await _addresses(host, port)
    except OSError as exc:
        raise ProbeError(f"cannot resolve {host}") from exc
    if not addrs or not all(public(a) for a in addrs):
        return None
    return addrs[0]


def _pinned(url: str, ip: str) -> tuple[httpx.URL, dict[str, str], dict[str, Any]]:
    """URL aimed at the vetted IP, with Host header and TLS server name kept on the hostname."""
    parts = urlsplit(url)
    target = httpx.URL(url).copy_with(host=ip)
    host_header = parts.netloc.rpartition("@")[2]
    ext: dict[str, Any] = {"sni_hostname": parts.hostname} if parts.scheme == "https" else {}
    return target, {"Host": host_header}, ext


async def _fetch(
    client: httpx.AsyncClient, url: str, r: dns.asyncresolver.Resolver | None = None
) -> dict[str, Any]:
    """GET with hand-followed redirects; every hop must resolve to public addresses only,
    and the connection goes to the address that was checked."""
    first_status = None
    for hop in range(MAX_HOPS + 1):
        parts = urlsplit(url)
        port = parts.port or (443 if parts.scheme == "https" else 80)
        try:
            ip = await vet_host(parts.hostname or "", port)
        except ProbeError:
            if hop == 0:
                raise
            ip = None
        if ip is None:
            if hop == 0:
                return {"status": None, "final_url": url, "body": "", "blocked": True}
            return {
                "status": first_status,
                "final_url": url,
                "body": "",
                "stopped": "redirect to a non-public address not followed",
            }
        target, headers, ext = _pinned(url, ip)
        async with client.stream("GET", target, headers=headers, extensions=ext) as resp:
            if first_status is None:
                first_status = resp.status_code
            buf = bytearray()
            async for chunk in resp.aiter_bytes():
                buf += chunk
                if len(buf) >= BODY_CAP:
                    break
            loc = resp.headers.get("location")
            if resp.is_redirect and loc:
                nxt = urljoin(url, loc)
                parts = urlsplit(nxt)
                if parts.scheme not in ("http", "https") or not parts.hostname:
                    return {"status": resp.status_code, "final_url": nxt, "body": ""}
                url = nxt  # checked (and pinned) at the top of the next hop
                continue
            body = buf.decode(resp.encoding or "utf-8", errors="replace")
            return {"status": resp.status_code, "final_url": url, "body": body}
    return {"status": first_status, "final_url": url, "body": "", "stopped": "too many redirects"}


async def web_info(
    domain: str,
    a_records: list[str],
    official: list[str],
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    r: dns.asyncresolver.Resolver | None = None,
) -> dict[str, Any]:
    """state, http_status, http_url, final_url, title, error."""
    out: dict[str, Any] = {
        "state": "no_web",
        "http_status": None,
        "http_url": None,
        "final_url": None,
        "title": None,
        "error": None,
    }
    if not a_records:
        out["error"] = "no A record"
        return out
    if not all(public(ip) for ip in a_records):
        out["state"] = "private"
        out["error"] = "resolves to a non-public address; not probed"
        return out
    r = r or _resolver()
    tls_error = None
    if transport is None:
        # No connection reuse: a pooled connection is keyed by IP, so it must not carry a
        # request for another hostname over a TLS session verified for the first one.
        transport = httpx.AsyncHTTPTransport(limits=httpx.Limits(max_keepalive_connections=0))
    async with httpx.AsyncClient(
        timeout=httpx.Timeout(8.0, connect=6.0),
        follow_redirects=False,
        headers={"User-Agent": UA, "Accept": "text/html,*/*;q=0.5"},
        transport=transport,
        trust_env=False,
    ) as client:
        for scheme in ("https", "http"):
            url = f"{scheme}://{domain}/"
            try:
                res = await _fetch(client, url, r)
            except ProbeError as exc:
                out["error"] = str(exc)
                continue
            except httpx.ConnectError as exc:
                msg = str(exc).lower()
                if scheme == "https" and ("certificate" in msg or "ssl" in msg or "tls" in msg):
                    tls_error = "TLS certificate not valid for this name"
                out["error"] = tls_error or "connection failed"
                continue
            except httpx.TimeoutException:
                out["error"] = "timed out"
                continue
            except httpx.HTTPError as exc:
                out["error"] = type(exc).__name__
                continue
            if res.get("blocked"):
                out["state"] = "private"
                out["error"] = "resolves to a non-public address; not probed"
                return out
            body = res["body"]
            out.update(
                http_status=res["status"],
                http_url=url,
                final_url=res["final_url"],
                title=_title(body),
                error=res.get("stopped") or tls_error,
            )
            host = (urlsplit(res["final_url"]).hostname or "").lower()
            low = body.lower()
            if host and any(host == o or host.endswith("." + o) for o in official):
                out["state"] = "redirect_official"
            elif any(k in low for k in PARKED):
                out["state"] = "parked"
            elif res["status"] is not None and 200 <= res["status"] < 300:
                out["state"] = "live"
            elif res["status"] is not None and 300 <= res["status"] < 400:
                out["state"] = "redirect"
            else:
                out["state"] = "http_error"
            return out
    if tls_error:
        out["state"] = "tls_error"
    return out


# --------------------------------------------------------------------------- registration


def _parse_date(v: str) -> datetime | None:
    v = v.strip()
    m = re.search(r"(\d{4})-(\d{2})-(\d{2})(?:[T ](\d{2}):(\d{2}):(\d{2}))?", v)
    if m:
        y, mo, d = int(m[1]), int(m[2]), int(m[3])
        h, mi, s = (int(m[4]), int(m[5]), int(m[6])) if m[4] else (0, 0, 0)
        try:
            return datetime(y, mo, d, h, mi, s, tzinfo=UTC)
        except ValueError:
            return None
    for fmt in ("%d-%b-%Y", "%d.%m.%Y", "%Y.%m.%d", "%d/%m/%Y", "%Y/%m/%d"):
        try:
            return datetime.strptime(v.split()[0], fmt).replace(tzinfo=UTC)
        except (ValueError, IndexError):
            continue
    return None


def parse_rdap(doc: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {"registered_at": None, "expires_at": None, "registrar": None}
    for ev in doc.get("events") or []:
        action, date = ev.get("eventAction"), ev.get("eventDate")
        if not isinstance(date, str):
            continue
        if action == "registration":
            out["registered_at"] = _parse_date(date)
        elif action == "expiration":
            out["expires_at"] = _parse_date(date)
    for ent in doc.get("entities") or []:
        if "registrar" in (ent.get("roles") or []):
            for item in (ent.get("vcardArray") or [None, []])[1]:
                if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                    out["registrar"] = str(item[3])[:200]
            if not out["registrar"]:
                for pid in ent.get("publicIds") or []:
                    out["registrar"] = f"IANA {pid.get('identifier')}"[:200]
    return out


def parse_whois(text: str) -> dict[str, Any]:
    out: dict[str, Any] = {"registered_at": None, "expires_at": None, "registrar": None}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, _, val = line.partition(":")
        key, val = key.strip().lower(), val.strip()
        if not val:
            continue
        if out["registered_at"] is None and key in DATE_KEYS:
            out["registered_at"] = _parse_date(val)
        elif out["expires_at"] is None and key in EXPIRY_KEYS:
            out["expires_at"] = _parse_date(val)
        elif out["registrar"] is None and key in ("registrar", "sponsoring registrar"):
            out["registrar"] = val[:200]
    return out


_bootstrap: dict[str, Any] = {"at": None, "map": {}}
BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"


async def _rdap_base(tld: str, client: httpx.AsyncClient) -> str | None:
    """The registry's RDAP base URL for a TLD, from the IANA bootstrap file (cached a day)."""
    at = _bootstrap["at"]
    if at is None or (datetime.now(UTC) - at).total_seconds() > 86400:
        try:
            resp = await client.get(BOOTSTRAP_URL)
            resp.raise_for_status()
            mapping: dict[str, str] = {}
            for tlds, urls in resp.json().get("services", []):
                https = [u for u in urls if u.startswith("https://")]
                for t in tlds if https else []:
                    mapping[t.lower()] = https[0].rstrip("/") + "/"
            _bootstrap.update(at=datetime.now(UTC), map=mapping)
        except (httpx.HTTPError, ValueError):
            if not _bootstrap["map"]:
                return "https://rdap.org/"  # fall back to the public redirector
    return _bootstrap["map"].get(tld)


async def rdap(
    domain: str, *, transport: httpx.AsyncBaseTransport | None = None
) -> dict[str, Any] | None:
    """Registration data from the registry's RDAP service.

    None when the TLD has no RDAP service or the registry does not know the name; raises
    ProbeError on other failures.
    """

    # Every hop (redirects included) is resolved once, refused unless public, and the
    # connection goes to that vetted address (no second lookup an attacker could rebind).
    pinned = transport or netguard.PinnedTransport(vet=netguard.vet_public)
    try:
        return await _rdap_lookup(domain, pinned)
    except netguard.UnsafeDestination as exc:
        raise ProbeError("RDAP server resolves to a non-public address") from exc


async def _rdap_lookup(domain: str, transport: httpx.AsyncBaseTransport) -> dict[str, Any] | None:
    async with httpx.AsyncClient(
        timeout=12.0,
        follow_redirects=True,
        max_redirects=3,
        headers={"User-Agent": UA, "Accept": "application/rdap+json, application/json"},
        transport=transport,
    ) as client:
        base = await _rdap_base(domain.rsplit(".", 1)[-1], client)
        if base is None:
            return None
        try:
            resp = await client.get(f"{base}domain/{domain}")
        except httpx.HTTPError as exc:
            raise ProbeError(f"RDAP: {type(exc).__name__}") from exc
        if resp.url.scheme != "https":
            raise ProbeError("RDAP server is not on HTTPS")
        if resp.status_code == 404:
            return None
        if resp.status_code >= 400:
            raise ProbeError(f"RDAP HTTP {resp.status_code}")
        try:
            return parse_rdap(resp.json())
        except (json.JSONDecodeError, ValueError) as exc:
            raise ProbeError("RDAP answer is not JSON") from exc


async def _whois_query(server: str, query: str) -> str:
    ip = await vet_host(server, 43)  # the referral comes from a WHOIS answer
    if ip is None:
        raise ProbeError(f"WHOIS server {server} resolves to a non-public address")
    reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, 43), timeout=8)
    try:
        writer.write(query.encode("idna") + b"\r\n")
        await writer.drain()
        data = bytearray()
        while len(data) < 64 * 1024:
            chunk = await asyncio.wait_for(reader.read(8192), timeout=10)
            if not chunk:
                break
            data += chunk
        return data.decode("utf-8", errors="replace")
    finally:
        writer.close()


async def whois(domain: str) -> dict[str, Any]:
    """Registration data over WHOIS (port 43): the TLD's server from IANA, then the domain."""
    tld = domain.rsplit(".", 1)[-1]
    try:
        iana = await _whois_query("whois.iana.org", tld)
        m = re.search(r"^(?:whois|refer):\s*(\S+)", iana, re.M)
        if not m:
            raise ProbeError("no WHOIS server for this TLD")
        return parse_whois(await _whois_query(m.group(1), domain))
    except (OSError, TimeoutError) as exc:
        raise ProbeError(f"WHOIS: {type(exc).__name__}") from exc


async def registration(
    domain: str, *, transport: httpx.AsyncBaseTransport | None = None
) -> dict[str, Any]:
    """registered_at, expires_at, registrar, source ('rdap' | 'whois'), error."""
    try:
        got = await rdap(domain, transport=transport)
        if got and (got["registered_at"] or got["registrar"]):
            return {**got, "source": "rdap", "error": None}
    except ProbeError as exc:
        rdap_error = str(exc)
    else:
        rdap_error = "no RDAP data"
    if transport is not None:  # tests: no raw sockets
        return {
            "registered_at": None,
            "expires_at": None,
            "registrar": None,
            "source": None,
            "error": rdap_error,
        }
    try:
        got = await whois(domain)
        if got["registered_at"] or got["registrar"]:
            return {**got, "source": "whois", "error": None}
        return {**got, "source": "whois", "error": "WHOIS answer has no dates"}
    except ProbeError as exc:
        return {
            "registered_at": None,
            "expires_at": None,
            "registrar": None,
            "source": None,
            "error": f"{rdap_error}; {exc}"[:200],
        }


# --------------------------------------------------------------------------- CT logs


async def ct_search(
    keyword: str, *, transport: httpx.AsyncBaseTransport | None = None
) -> list[tuple[str, datetime | None]]:
    """Host names in unexpired certificates containing the keyword (crt.sh)."""
    async with httpx.AsyncClient(
        timeout=httpx.Timeout(60.0, connect=10.0),
        headers={"User-Agent": UA, "Accept": "application/json"},
        transport=transport,
    ) as client:
        try:
            async with client.stream(
                "GET",
                "https://crt.sh/",
                params={"q": f"%{keyword}%", "output": "json", "exclude": "expired"},
            ) as resp:
                if resp.status_code >= 400:
                    raise ProbeError(f"crt.sh HTTP {resp.status_code}")
                buf = bytearray()
                async for chunk in resp.aiter_bytes():
                    buf += chunk
                    if len(buf) > CT_CAP:
                        raise ProbeError("crt.sh answer larger than 8 MB; use a longer keyword")
        except httpx.HTTPError as exc:
            raise ProbeError(f"crt.sh: {type(exc).__name__}") from exc
    try:
        rows = json.loads(bytes(buf) or b"[]")
    except json.JSONDecodeError as exc:
        raise ProbeError("crt.sh answer is not JSON") from exc
    out: dict[str, datetime | None] = {}
    for row in rows if isinstance(rows, list) else []:
        seen = _parse_date(str(row.get("entry_timestamp") or row.get("not_before") or ""))
        for name in str(row.get("name_value") or "").splitlines():
            name = name.strip().lower().lstrip("*.")
            if name and (name not in out or (seen and (out[name] is None or seen < out[name]))):
                out[name] = seen
    return list(out.items())
