"""NV03: a connector can refuse UDP, whose source address anyone on the path can forge."""

from __future__ import annotations

import asyncio

from tests.test_syslog import FGT_IPS, _connector, cleanup, pan_threat  # noqa: F401
from vexora.automation.response import sources as rs
from vexora.db.session import get_sessionmaker
from vexora.integrations.syslog import receiver


def test_transport_option_offered_and_defaults() -> None:
    spec = rs.SYSLOG_TRANSPORT
    assert spec.default == "tcp" and set(spec.options or []) == {"any", "tcp", "tls"}
    # stored configs without the field keep accepting UDP (no silent outage on upgrade)
    assert rs.FortiGateSyslogConfig(syslog_sources="192.0.2.10").syslog_transport == "any"


async def test_udp_refused_when_connector_requires_tcp(cleanup) -> None:  # type: ignore[no-untyped-def]  # noqa: F811
    pan = await _connector(
        "paloalto",
        "pan-os",
        url="https://pa.example",
        pinned_sha256="ab" * 32,
        ingest_alerts="syslog",
        syslog_sources="192.0.2.7",
        syslog_transport="tcp",
        orchestrate_min_severity="none",
    )
    cleanup.append(pan.id)
    rx = receiver.Receiver(get_sessionmaker())
    await rx.refresh()
    rx.handle(pan_threat(seqno="u1").encode(), "192.0.2.7", "udp")  # forged-source UDP
    assert rx.stats.wrong_transport == 1 and rx.stats.accepted == 0
    rx.handle(pan_threat(seqno="t1").encode(), "192.0.2.7", "tcp")
    assert rx.stats.accepted == 1
    rx.handle(pan_threat(seqno="s1").encode(), "192.0.2.7", "tls")
    assert rx.stats.accepted == 2


async def test_tls_only_connector_closes_plain_tcp(cleanup) -> None:  # type: ignore[no-untyped-def]  # noqa: F811
    fgt = await _connector(
        "paloalto",
        "pan-os",
        url="https://pa.example",
        pinned_sha256="ab" * 32,
        ingest_alerts="syslog",
        syslog_sources="127.0.0.1",
        syslog_transport="tls",
        orchestrate_min_severity="none",
    )
    cleanup.append(fgt.id)
    rx = receiver.Receiver(get_sessionmaker())
    await rx.refresh()
    server = await asyncio.start_server(rx.serve_tcp, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    r, w = await asyncio.open_connection("127.0.0.1", port)
    w.write(FGT_IPS.encode() + b"\n")
    await w.drain()
    try:
        assert await asyncio.wait_for(r.read(), 5) == b""
    except ConnectionResetError:
        pass
    w.close()
    server.close()
    assert rx.stats.wrong_transport == 1 and rx.stats.received == 0
