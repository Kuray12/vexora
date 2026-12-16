"""VEXORA syslog receiver: ``vexora syslog-receiver`` (compose profile ``syslog``).

- Listens on UDP and TCP (RFC 6587 octet counting or newline framing), and optionally TLS
  (RFC 5425) with an optional client-certificate CA.
- A message is accepted only from a sender address listed on an enabled firewall connector
  whose alert import is set to Syslog. TCP connections from other addresses are closed at once.
- Messages are parsed immediately; only threat / IPS / antivirus events at or above the
  connector's import severity are stored (``syslog_messages``). Traffic logs are dropped.
- Bounded everywhere: message size, TCP connections, per-sender rate, pending rows per
  connector. Counters and a heartbeat are written every few seconds (system_settings).
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import logging
import ssl
import time
import uuid
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import func, insert, select
from sqlalchemy.dialects.postgresql import insert as pg_insert

from vexora.db.base import utcnow
from vexora.integrations.syslog import parsers, status
from vexora.integrations.syslog.config import Network, parse_sources
from vexora.integrations.syslog.models import SyslogMessage

log = logging.getLogger("vexora.syslog")

RANK = parsers.RANK
MAX_TCP_CONNECTIONS = 256
TCP_IDLE_SECONDS = 600
SEPARATORS = (b" ", bytes([0]), bytes([10]), bytes([13]))  # between frames
RATE_PER_SENDER = 2000  # messages per second
MAX_PENDING = 200_000  # per connector, until the next import
FLUSH_ROWS = 500
FLUSH_SECONDS = 1.0
REFRESH_SECONDS = 30.0
HEARTBEAT_SECONDS = 15.0
# Per-sender state is bounded: a spoofed UDP source sweep across wide allowlisted networks
# must not grow memory without limit (oldest sender stats are evicted, LRU).
MAX_SENDERS = 1024
MAX_RATE_ENTRIES = 4096


@dataclass
class Route:
    connector_id: uuid.UUID
    vendor: str
    min_severity: str
    tz: str
    networks: list[Network]
    transport: str = "any"  # which transports this connector accepts: any / tcp / tls


@dataclass
class Stats:
    received: int = 0
    accepted: int = 0
    unknown_sender: int = 0
    not_security_event: int = 0
    below_severity: int = 0
    rate_limited: int = 0
    queue_full: int = 0
    oversize: int = 0
    wrong_transport: int = 0
    senders: dict[str, dict[str, Any]] = field(default_factory=dict)


class Receiver:
    def __init__(self, sessionmaker: Any) -> None:
        self.sm = sessionmaker
        self.routes: list[Route] = []
        self.pending: dict[uuid.UUID, int] = {}
        self.buffer: list[dict[str, Any]] = []
        self.stats = Stats()
        self.ports: list[str] = []
        self._rate: dict[str, tuple[int, int]] = {}
        self._tcp = 0

    # ------------------------------------------------------------------ routing

    async def refresh(self) -> None:
        from vexora.integrations.connectors.models import Connector

        async with self.sm() as db:
            rows = (await db.scalars(select(Connector).where(Connector.enabled.is_(True)))).all()
            routes = []
            for c in rows:
                cfg = c.config or {}
                if cfg.get("ingest_alerts") != "syslog" or c.vendor not in parsers.PARSERS:
                    continue
                try:
                    nets = parse_sources(cfg.get("syslog_sources"))
                except ValueError:
                    continue
                routes.append(
                    Route(
                        c.id,
                        c.vendor,
                        str(cfg.get("ingest_min_severity") or "high"),
                        str(cfg.get("log_timezone") or "UTC"),
                        nets,
                        str(cfg.get("syslog_transport") or "any"),
                    )
                )
            counts = await db.execute(
                select(SyslogMessage.connector_id, func.count()).group_by(
                    SyslogMessage.connector_id
                )
            )
            self.pending = {cid: n for cid, n in counts.all()}
        # most specific network first; ties: stable connector order
        self.routes = sorted(routes, key=lambda r: str(r.connector_id))

    def route(self, ip: str) -> Route | None:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
            addr = addr.ipv4_mapped
        best: tuple[int, Route] | None = None
        for r in self.routes:
            for n in r.networks:
                if addr.version == n.version and addr in n:
                    if best is None or n.prefixlen > best[0]:
                        best = (n.prefixlen, r)
        return best[1] if best else None

    def known(self, ip: str) -> bool:
        return self.route(ip) is not None

    # ------------------------------------------------------------------ messages

    def _allow(self, ip: str) -> bool:
        sec = int(time.monotonic())
        if ip not in self._rate and len(self._rate) >= MAX_RATE_ENTRIES:
            # windows from earlier seconds are worthless: drop them; if this second alone
            # already has that many senders, new ones are rate limited until it passes
            self._rate = {k: v for k, v in self._rate.items() if v[0] == sec}
            if len(self._rate) >= MAX_RATE_ENTRIES:
                return False
        start, n = self._rate.get(ip, (sec, 0))
        if start != sec:
            start, n = sec, 0
        if n >= RATE_PER_SENDER:
            return False
        self._rate[ip] = (start, n + 1)
        return True

    @staticmethod
    def _transport_ok(r: Route, via: str) -> bool:
        if r.transport == "tls":
            return via == "tls"
        if r.transport == "tcp":
            return via in ("tcp", "tls")
        return True

    def handle(self, raw: bytes, ip: str, via: str = "udp") -> None:
        st = self.stats
        st.received += 1
        if len(raw) > parsers.MAX_MESSAGE:
            st.oversize += 1
            return
        r = self.route(ip)
        if r is None:
            st.unknown_sender += 1
            return
        if not self._transport_ok(r, via):
            st.wrong_transport += 1
            return
        if not self._allow(ip):
            st.rate_limited += 1
            return
        sender = st.senders.pop(ip, None) or {"received": 0}
        st.senders[ip] = sender  # re-inserted: dict order is least- to most-recently seen
        if len(st.senders) > MAX_SENDERS:
            del st.senders[next(iter(st.senders))]
        sender["received"] += 1
        sender["last_at"] = utcnow().isoformat()
        p = parsers.parse(r.vendor, raw, tz=r.tz)
        if p is None:
            st.not_security_event += 1
            return
        if RANK.get(p.severity, 2) < RANK.get(r.min_severity, 3):
            st.below_severity += 1
            return
        if self.pending.get(r.connector_id, 0) >= MAX_PENDING:
            st.queue_full += 1
            return
        self.pending[r.connector_id] = self.pending.get(r.connector_id, 0) + 1
        st.accepted += 1
        self.buffer.append(
            {
                "connector_id": r.connector_id,
                "source_ip": ip,
                "event_id": p.event_id[:256],
                "severity": p.severity,
                "time_ms": p.time_ms,
                "document": p.document,
            }
        )

    async def flush(self) -> int:
        rows, self.buffer = self.buffer, []
        if not rows:
            return 0
        try:
            async with self.sm() as db:
                await db.execute(insert(SyslogMessage), rows)
                await db.commit()
        except Exception:
            # keep them for the next round (bounded: the oldest are dropped first)
            self.buffer = (rows + self.buffer)[-20 * FLUSH_ROWS :]
            raise
        return len(rows)

    async def heartbeat(self) -> None:
        from vexora.core.settings.models import SystemSetting

        st = self.stats
        senders = dict(
            sorted(st.senders.items(), key=lambda kv: kv[1].get("last_at", ""), reverse=True)[:200]
        )
        value = {
            "heartbeat": utcnow().isoformat(),
            "ports": self.ports,
            "routes": len(self.routes),
            "counters": {
                k: getattr(st, k)
                for k in (
                    "received",
                    "accepted",
                    "unknown_sender",
                    "not_security_event",
                    "below_severity",
                    "rate_limited",
                    "queue_full",
                    "oversize",
                    "wrong_transport",
                )
            },
            "senders": senders,
        }
        async with self.sm() as db:
            stmt = pg_insert(SystemSetting).values(key=status.KEY, value=value)
            await db.execute(
                stmt.on_conflict_do_update(
                    index_elements=[SystemSetting.key],
                    set_={"value": stmt.excluded.value, "updated_at": utcnow()},
                )
            )
            await db.commit()

    # ------------------------------------------------------------------ transports

    async def serve_tcp(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername") or ("", 0)
        ip = str(peer[0])
        via = "tls" if writer.get_extra_info("ssl_object") is not None else "tcp"
        r = self.route(ip)
        if r is None:
            self.stats.unknown_sender += 1
            writer.close()
            return
        if not self._transport_ok(r, via):
            self.stats.wrong_transport += 1
            writer.close()
            return
        if self._tcp >= MAX_TCP_CONNECTIONS:
            self.stats.rate_limited += 1
            writer.close()
            return
        self._tcp += 1
        try:
            async for msg in frames(reader):
                self.handle(msg, ip, via)
        except (
            TimeoutError,
            ConnectionError,
            asyncio.IncompleteReadError,
            asyncio.LimitOverrunError,
            ssl.SSLError,
        ):
            pass
        finally:
            self._tcp -= 1
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()


async def frames(reader: asyncio.StreamReader) -> Any:
    """RFC 6587: octet counting ("123 <msg>") or non-transparent framing (LF / NUL)."""
    while True:
        first = await asyncio.wait_for(reader.read(1), TCP_IDLE_SECONDS)
        if not first:
            return
        if first in SEPARATORS:
            continue
        if first.isdigit():
            digits = first
            while True:
                ch = await asyncio.wait_for(reader.readexactly(1), TCP_IDLE_SECONDS)
                if ch == b" ":
                    break
                if not ch.isdigit() or len(digits) > 6:
                    # not a length prefix: treat the line as a plain message
                    try:
                        rest = await asyncio.wait_for(reader.readuntil(b"\n"), TCP_IDLE_SECONDS)
                    except asyncio.LimitOverrunError as exc:
                        raise ConnectionError("line too long") from exc
                    yield digits + ch + rest.rstrip(b"\r\n")
                    digits = b""
                    break
                digits += ch
            if not digits:
                continue
            n = int(digits)
            if n > parsers.MAX_MESSAGE:
                raise ConnectionError("frame too large")
            yield await asyncio.wait_for(reader.readexactly(n), TCP_IDLE_SECONDS)
        else:
            try:
                rest = await asyncio.wait_for(reader.readuntil(b"\n"), TCP_IDLE_SECONDS)
            except asyncio.LimitOverrunError as exc:
                raise ConnectionError("line too long") from exc
            except asyncio.IncompleteReadError as exc:
                if exc.partial or first:
                    yield first + exc.partial
                return
            for part in (first + rest).split(b"\x00"):
                part = part.rstrip(b"\r\n")
                if part:
                    yield part


class _Udp(asyncio.DatagramProtocol):
    def __init__(self, rx: Receiver) -> None:
        self.rx = rx

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        self.rx.handle(data, str(addr[0]), "udp")


def tls_context(cert: str, key: str, client_ca: str | None) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert, key)
    if client_ca:
        ctx.load_verify_locations(client_ca)
        ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


async def run(
    *,
    host: str = "0.0.0.0",  # noqa: S104 - a syslog receiver listens on the network
    udp_port: int | None = 5514,
    tcp_port: int | None = 5514,
    tls_port: int | None = None,
    tls: ssl.SSLContext | None = None,
    sessionmaker: Any = None,
    stop: asyncio.Event | None = None,
) -> Receiver:
    from vexora.db.session import get_sessionmaker

    rx = Receiver(sessionmaker or get_sessionmaker())
    await rx.refresh()
    loop = asyncio.get_running_loop()
    servers: list[Any] = []
    if udp_port:
        transport, _ = await loop.create_datagram_endpoint(
            lambda: _Udp(rx), local_addr=(host, udp_port)
        )
        servers.append(transport)
        rx.ports.append(f"udp/{udp_port}")
    limit = parsers.MAX_MESSAGE + 16
    if tcp_port:
        servers.append(await asyncio.start_server(rx.serve_tcp, host, tcp_port, limit=limit))
        rx.ports.append(f"tcp/{tcp_port}")
    if tls_port and tls:
        servers.append(
            await asyncio.start_server(rx.serve_tcp, host, tls_port, ssl=tls, limit=limit)
        )
        rx.ports.append(f"tls/{tls_port}")
    log.info("syslog receiver listening on %s", ", ".join(rx.ports))
    stop = stop or asyncio.Event()
    last_refresh = last_beat = time.monotonic()
    await rx.heartbeat()
    try:
        while not stop.is_set():
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(stop.wait(), FLUSH_SECONDS)
            try:
                await rx.flush()
                now = time.monotonic()
                if now - last_refresh >= REFRESH_SECONDS:
                    await rx.refresh()
                    last_refresh = now
                if now - last_beat >= HEARTBEAT_SECONDS:
                    await rx.heartbeat()
                    last_beat = now
            except Exception:  # database hiccup: keep listening, retry next round
                log.exception("syslog receiver: storing messages failed")
    finally:
        await rx.flush()
        for s in servers:
            s.close()
    return rx
