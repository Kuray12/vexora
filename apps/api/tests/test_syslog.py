"""Syslog ingestion for firewalls / network security devices."""

from __future__ import annotations

import asyncio
import socket
import uuid
from datetime import timedelta
from typing import Any

import pytest
from pydantic import ValidationError
from sqlalchemy import delete, func, select

from vexora.automation.response import sources as rs
from vexora.automation.response.feed.adapter import FeedAdapter
from vexora.core.settings.models import SystemSetting
from vexora.db.base import utcnow
from vexora.db.session import get_sessionmaker
from vexora.integrations.connectors import service as isvc
from vexora.integrations.connectors import vendors
from vexora.integrations.connectors.models import Connector
from vexora.integrations.syslog import parsers, receiver, status
from vexora.integrations.syslog.models import SyslogMessage
from vexora.soc_operations.alerts.models import Alert

FGT_IPS = (
    '<185>date=2026-12-09 time=10:00:01 devname="FGT-HQ" devid="FG100FTK19000001" '
    'eventtime=1765249201123456789 tz="+0700" logid="0419016384" type="utm" subtype="ips" '
    'eventtype="signature" level="alert" vd="root" severity="high" srcip=45.33.32.156 '
    'srcport=51234 dstip=10.0.0.8 dstport=22 sessionid=12345 action="dropped" '
    'attack="SSH.Brute.Force" attackid=12345 crlevel="critical" msg="brute_force: SSH"'
)
FGT_TRAFFIC = (
    '<189>date=2026-12-09 time=10:00:02 devid="FG100FTK19000001" logid="0000000013" '
    'type="traffic" subtype="forward" srcip=10.0.0.8 dstip=8.8.8.8 action="accept"'
)
FGT_LOW = FGT_IPS.replace('crlevel="critical"', 'crlevel="low"').replace(
    "sessionid=12345", "sessionid=99"
)


def pan_threat(seqno: str = "9876543", severity: str = "critical") -> str:
    row = {
        "future_use1": "1",
        "receive_time": "2026/12/09 08:00:00",
        "serial": "007200001056",
        "type": "THREAT",
        "subtype": "spyware",
        "future_use2": "2561",
        "time_generated": "2026/12/09 08:00:00",
        "src": "10.0.0.5",
        "dst": "203.0.113.50",
        "natsrc": "198.51.100.1",
        "natdst": "203.0.113.50",
        "rule": "allow-out",
        "srcuser": "corp\\jdoe",
        "dstuser": "",
        "app": "web-browsing",
        "vsys": "vsys1",
        "from": "trust",
        "to": "untrust",
        "inbound_if": "ethernet1/2",
        "outbound_if": "ethernet1/1",
        "logset": "default",
        "future_use3": "",
        "sessionid": "123456",
        "repeatcnt": "1",
        "sport": "51515",
        "dport": "443",
        "natsport": "40000",
        "natdport": "443",
        "flags": "0x80400000",
        "proto": "tcp",
        "action": "reset-both",
        "misc": '"evil.example/beacon, path"',
        "threatid": "Cobalt Strike C2(86465)",
        "category": "malware",
        "severity": severity,
        "direction": "client-to-server",
        "seqno": seqno,
    }
    assert list(row) == list(parsers.PAN_THREAT_FIELDS)
    return "<14>Dec  9 08:00:00 PA-VM " + ",".join(row.values()) + ",0x0,US,10.0.0.0-10.255.255.255"


HUAWEI_IPS = (
    "<188>Dec  9 2026 03:00:00 USG6000E %%01IPS/4/DETECT(l)[0]:An intrusion was detected. "
    '(SyslogId=1, VSys="public", Policy="trust-untrust", SrcIp=45.33.32.156, '
    "DstIp=10.0.0.8, SrcPort=4444, DstPort=80, SrcZone=untrust, DstZone=trust, "
    'User="unknown", Protocol=TCP, Application="HTTP", Profile="default", '
    'SignName="Apache Struts2 RCE", SignId=1000123, EventNum=1, Target=server, '
    "Severity=high, Os=all, Category=Vulnerability, Reference=CVE-2017-5638, Action=Block)"
)
HUAWEI_AV = (
    "<188>Dec  9 2026 03:00:01 USG6000E %%01AV/4/VIRUS(l)[1]:A virus was detected. "
    '(SyslogId=2, VSys="public", Policy="p1", SrcIp=203.0.113.9, DstIp=10.0.0.9, '
    'SrcPort=80, DstPort=50000, User="corp\\\\jdoe", Protocol=TCP, Application="HTTP", '
    'Direction=download, FileName="invoice.exe", VirusName="Trojan.Generic", Action=Block)'
)
CEF = (
    "<134>Dec 9 10:00:00 cp-mgmt CEF:0|Check Point|VPN-1 & FireWall-1|R81|IPS|"
    "Microsoft Exchange RCE|9|src=45.33.32.156 dst=10.0.0.20 act=Prevent "
    "suser=CORP\\\\jdoe externalId=0x5f1a rt=1765249201000 cs1Label=Protection Name "
    "cs1=Exchange RCE attempt request=https://mail.example/owa"
)
LEEF2 = (
    "<13>Dec 9 10:00:00 sophos LEEF:2.0|Sophos|XGS|19.5|IPS_DETECT|^|"
    "src=45.33.32.157^dst=10.0.0.21^sev=7^cat=IPS^usrName=jdoe^name=SQL injection"
)


# --------------------------------------------------------------------------- parsers


def test_fortigate_parser_matches_the_api_document_shape() -> None:
    p = parsers.parse("fortinet", FGT_IPS.encode())
    assert p is not None and p.severity == "critical"
    assert p.time_ms == 1765249201123  # eventtime in ns
    assert p.event_id == "fgt/FG100FTK19000001/0419016384/1765249201123456789/12345"
    assert p.document["_subtype"] == "ips" and p.document["attack"] == "SSH.Brute.Force"
    assert parsers.parse("fortinet", FGT_TRAFFIC.encode()) is None  # traffic is not imported


def test_fortigate_date_time_with_zone() -> None:
    line = FGT_IPS.replace("eventtime=1765249201123456789 ", "")
    p = parsers.parse("fortinet", line.encode())
    assert p is not None and p.time_ms is not None
    # 10:00:01 at +07:00 = 03:00:01 UTC
    assert p.time_ms % 86_400_000 == (3 * 3600 + 1) * 1000


def test_panos_threat_csv() -> None:
    p = parsers.parse("paloalto", pan_threat().encode(), tz="Asia/Jakarta")
    assert p is not None and p.severity == "critical"
    d = p.document
    assert (d["src"], d["dst"], d["srcuser"]) == ("10.0.0.5", "203.0.113.50", "corp\\jdoe")
    assert d["misc"] == "evil.example/beacon, path"  # quoted CSV field with a comma
    assert p.event_id == "panos/007200001056/9876543"
    assert p.time_ms is not None and p.time_ms % 86_400_000 == 1 * 3600 * 1000  # 08:00 WIB
    traffic = pan_threat().replace(",THREAT,spyware,", ",TRAFFIC,end,")
    assert parsers.parse("paloalto", traffic.encode()) is None


def test_huawei_ips_and_av() -> None:
    p = parsers.parse("huawei", HUAWEI_IPS.encode())
    assert p is not None and p.severity == "high"
    assert p.document["SignName"] == "Apache Struts2 RCE"
    assert p.document["SrcIp"] == "45.33.32.156" and p.document["_device"] == "USG6000E"
    av = parsers.parse("huawei", HUAWEI_AV.encode())
    assert av is not None and av.severity == "high" and av.document["VirusName"]
    other = "<190>Dec  9 2026 03:00:00 USG %%01SHELL/5/CMDRECORD(s)[0]:Recorded command (x=1)"
    assert parsers.parse("huawei", other.encode()) is None


def test_cef_and_leef() -> None:
    c = parsers.parse("syslog", CEF.encode())
    assert c is not None and c.severity == "critical" and c.time_ms == 1765249201000
    assert c.document["cs1"] == "Exchange RCE attempt"
    assert c.document["device_vendor"] == "Check Point"
    assert c.event_id == "cef/Check Point/VPN-1 & FireWall-1/0x5f1a"
    piped = "CEF:0|V|P|1|sig|Name with \\| pipe|5|src=1.2.3.4 msg=a\\=b"
    pc = parsers.parse("syslog", piped.encode())
    assert pc is not None and pc.document["name"] == "Name with | pipe"
    assert pc.document["msg"] == "a=b" and pc.severity == "medium"
    lf = parsers.parse("syslog", LEEF2.encode())
    assert lf is not None and lf.severity == "high"
    assert lf.document["src"] == "45.33.32.157" and lf.document["name"] == "SQL injection"
    leef1 = "LEEF:1.0|Imperva|WAF|14|XSS|src=1.1.1.1\tdst=10.0.0.1\tsev=3"
    l1 = parsers.parse("syslog", leef1.encode())
    assert l1 is not None and l1.severity == "low" and l1.document["dst"] == "10.0.0.1"


@pytest.mark.parametrize(
    "raw",
    [b"", b"\x00\xff\xfe", b"<13>hello", b"CEF:0|only|three", b"LEEF:", b"A" * 70_000],
)
def test_parsers_never_raise(raw: bytes) -> None:
    for vendor in ("fortinet", "paloalto", "huawei", "syslog", "unknown"):
        assert parsers.parse(vendor, raw) is None


def test_syslog_settings_validation() -> None:
    fgt = vendors.get("fortinet", "fortigate")
    with pytest.raises(ValidationError, match="Syslog senders"):
        fgt.config_model(url="https://fgt.example", ingest_alerts="syslog")
    with pytest.raises(ValidationError, match="too broad"):
        fgt.config_model(
            url="https://fgt.example", ingest_alerts="syslog", syslog_sources="10.0.0.0/8"
        )
    ok = fgt.config_model(
        url="https://fgt.example", ingest_alerts="syslog", syslog_sources="192.0.2.10 192.0.2.11"
    )
    assert ok.syslog_sources == "192.0.2.10/32, 192.0.2.11/32"
    hw = vendors.get("huawei", "usg")
    with pytest.raises(ValidationError):  # Huawei has no alert API: syslog only
        hw.config_model(host="192.0.2.1", ingest_alerts="on")
    generic = vendors.get("syslog", "cef-leef")
    assert generic.kind == "network" and generic.ingests_alerts
    assert generic.config_model.model_fields["response_mode"].default == "none"  # opt-in
    keys = [f.key for f in generic.fields]
    assert "syslog_sources" in keys and "url" not in keys
    labels = next(f for f in fgt.fields if f.key == "ingest_alerts").option_labels
    assert labels and set(labels) == {"off", "on", "syslog"}


# --------------------------------------------------------------------------- receiver + import


def _free_port(kind: int) -> int:
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


async def _connector(vendor: str, product: str, **cfg: Any) -> Connector:
    spec = vendors.get(vendor, product)
    config = spec.config_model(**cfg)
    creds = {
        "fortinet": {"api_token": "t" * 20},
        "paloalto": {"api_key": "k" * 20},
        "huawei": {"username": "u", "password": "p" * 10},
    }.get(vendor, {})
    async with get_sessionmaker()() as db:
        c = Connector(
            id=uuid.uuid4(),
            name=f"syslog {vendor} {uuid.uuid4().hex[:6]}",
            kind="network",
            vendor=vendor,
            product=product,
            enabled=True,
            config=config.model_dump(),
            sync_interval_seconds=60,
            credentials_encrypted=isvc._encrypt_credentials(
                spec.credentials_model.model_validate(creds)
            ),
            health="unknown",
        )
        db.add(c)
        await db.commit()
        return c


@pytest.fixture
async def cleanup() -> Any:
    made: list[uuid.UUID] = []
    yield made
    async with get_sessionmaker()() as db:
        await db.execute(delete(Alert).where(Alert.connector_id.in_(made)))
        await db.execute(delete(Connector).where(Connector.id.in_(made)))
        await db.execute(delete(SystemSetting).where(SystemSetting.key == status.KEY))
        await db.commit()


async def _pending(cid: uuid.UUID) -> int:
    async with get_sessionmaker()() as db:
        return int(
            await db.scalar(
                select(func.count())
                .select_from(SyslogMessage)
                .where(SyslogMessage.connector_id == cid)
            )
            or 0
        )


async def test_receiver_udp_tcp_and_import(cleanup) -> None:  # type: ignore[no-untyped-def]
    fgt = await _connector(
        "fortinet",
        "fortigate",
        url="https://fgt.example",
        pinned_sha256="ab" * 32,
        ingest_alerts="syslog",
        syslog_sources="127.0.0.1",
        orchestrate_min_severity="none",
    )
    cleanup.append(fgt.id)
    udp, tcp = _free_port(socket.SOCK_DGRAM), _free_port(socket.SOCK_STREAM)
    stop = asyncio.Event()
    task = asyncio.create_task(
        receiver.run(host="127.0.0.1", udp_port=udp, tcp_port=tcp, stop=stop)
    )
    await asyncio.sleep(0.5)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.sendto(FGT_IPS.encode(), ("127.0.0.1", udp))
        s.sendto(FGT_TRAFFIC.encode(), ("127.0.0.1", udp))  # dropped: not a security event
        s.sendto(FGT_LOW.encode(), ("127.0.0.1", udp))  # dropped: below the import severity
    await asyncio.sleep(0.3)
    # TCP: one octet-counted frame and one newline-framed message (same event → deduplicated)
    second = FGT_IPS.replace("sessionid=12345", "sessionid=777").encode()
    _r, w = await asyncio.open_connection("127.0.0.1", tcp)
    w.write(str(len(second)).encode() + b" " + second)
    w.write(FGT_IPS.encode() + b"\n")
    await w.drain()
    w.close()
    for _ in range(50):
        if await _pending(fgt.id) >= 3:
            break
        await asyncio.sleep(0.1)
    stop.set()
    rx = await task
    await rx.heartbeat()  # normally every 15 s
    assert await _pending(fgt.id) == 3
    assert rx.stats.not_security_event == 1 and rx.stats.below_severity == 1
    st = await status.load()
    assert st and status.running(st) and "127.0.0.1" in st["senders"]
    assert st["ports"] == [f"udp/{udp}", f"tcp/{tcp}"]

    async with get_sessionmaker()() as db:
        c = await db.get(Connector, fgt.id)
        assert c is not None
        job = await isvc.sync(db, c)
        assert job.status == "succeeded", job.error
        assert job.inserted == 2 and job.duplicates == 1
        rows = (await db.scalars(select(Alert).where(Alert.connector_id == fgt.id))).all()
        assert {a.source_vendor for a in rows} == {"fortinet"}
        assert all(a.severity == "critical" and a.category == "network" for a in rows)
        assert rows[0].title.startswith("SSH.Brute.Force: 45.33.32.156")
    assert await _pending(fgt.id) == 0  # consumed in the import transaction


async def test_routing_limits_and_stale_receiver(cleanup, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    pan = await _connector(
        "paloalto",
        "pan-os",
        url="https://pa.example",
        pinned_sha256="ab" * 32,
        ingest_alerts="syslog",
        syslog_sources="192.0.2.0/24",
        log_timezone="Asia/Jakarta",
        orchestrate_min_severity="none",
    )
    hw = await _connector(
        "huawei",
        "usg",
        host="192.0.2.50",
        pinned_sha256="ab" * 32,
        trusted_certificate={"host_key": "ssh-ed25519 AAAA"},
        ingest_alerts="syslog",
        syslog_sources="192.0.2.50",
        orchestrate_min_severity="none",
    )
    cleanup.extend([pan.id, hw.id])
    rx = receiver.Receiver(get_sessionmaker())
    await rx.refresh()
    # the most specific sender network wins
    assert rx.route("192.0.2.50").connector_id == hw.id  # type: ignore[union-attr]
    assert rx.route("192.0.2.7").connector_id == pan.id  # type: ignore[union-attr]
    assert rx.route("::ffff:192.0.2.7").connector_id == pan.id  # type: ignore[union-attr]
    rx.handle(pan_threat().encode(), "198.51.100.1")
    assert rx.stats.unknown_sender == 1
    rx.handle(pan_threat().encode(), "192.0.2.7")
    rx.handle(HUAWEI_IPS.encode(), "192.0.2.50")
    rx.handle(HUAWEI_AV.encode(), "192.0.2.50")
    rx.handle(b"x" * 70_000, "192.0.2.7")
    assert rx.stats.oversize == 1 and rx.stats.accepted == 3
    monkeypatch.setattr(receiver, "RATE_PER_SENDER", 2)
    rx._rate.clear()
    for i in range(4):
        rx.handle(pan_threat(seqno=str(i)).encode(), "192.0.2.8")
    assert rx.stats.rate_limited == 2
    monkeypatch.setattr(receiver, "MAX_PENDING", rx.pending[pan.id])
    rx.handle(pan_threat(seqno="x1").encode(), "192.0.2.9")
    assert rx.stats.queue_full == 1
    await rx.flush()

    async with get_sessionmaker()() as db:
        c = await db.get(Connector, hw.id)
        assert c is not None
        job = await isvc.sync(db, c)  # no heartbeat yet → receiver not running
        assert job.status == "failed" and "not running" in (job.error or "")
    await rx.heartbeat()
    async with get_sessionmaker()() as db:
        c = await db.get(Connector, hw.id)
        assert c is not None
        job = await isvc.sync(db, c)
        assert job.status == "succeeded" and job.inserted == 2, job.error
        got = {
            a.category: a
            for a in (await db.scalars(select(Alert).where(Alert.connector_id == hw.id))).all()
        }
        assert got["network"].title.startswith("Apache Struts2 RCE: 45.33.32.156")
        assert got["malware"].severity == "high" and "malware_detected" in got["malware"].signals
        c = await db.get(Connector, pan.id)
        assert c is not None
        job = await isvc.sync(db, c)
        assert job.status == "succeeded" and job.inserted == 3, job.error
        a = await db.scalar(
            select(Alert).where(
                Alert.connector_id == pan.id, Alert.source_event_id == "panos/007200001056/9876543"
            )
        )
        assert a is not None and a.severity == "critical" and "outbound_c2" in a.signals
        assert a.event_time.hour == 1  # 08:00 WIB
    # stale heartbeat → not running
    st = await status.load()
    assert st is not None
    old = {**st, "heartbeat": (utcnow() - timedelta(minutes=5)).isoformat()}
    assert not status.running(old)


async def test_generic_cef_device(cleanup) -> None:  # type: ignore[no-untyped-def]
    dev = await _connector(
        "syslog", "cef-leef", syslog_sources="198.51.100.20", orchestrate_min_severity="none"
    )
    cleanup.append(dev.id)
    rx = receiver.Receiver(get_sessionmaker())
    await rx.refresh()
    rx.handle(CEF.encode(), "198.51.100.20")
    rx.handle(LEEF2.encode(), "198.51.100.20")
    rx.handle(b"<13>Dec 9 10:00:00 host plain text message", "198.51.100.20")
    assert rx.stats.accepted == 2 and rx.stats.not_security_event == 1
    await rx.flush()
    await rx.heartbeat()
    adapter = FeedAdapter(rs.SyslogDeviceConfig(syslog_sources="198.51.100.20"), "syslog", "x")
    res = await adapter.test_connection()
    assert res.ok and "198.51.100.20" in res.checks[1].detail
    async with get_sessionmaker()() as db:
        c = await db.get(Connector, dev.id)
        assert c is not None
        job = await isvc.sync(db, c)
        assert job.status == "succeeded" and job.inserted == 2, job.error
        rows = {
            a.source_vendor: a
            for a in (await db.scalars(select(Alert).where(Alert.connector_id == dev.id))).all()
        }
        cp = rows["check-point"]
        assert cp.severity == "critical" and cp.title.startswith("Microsoft Exchange RCE")
        values = {(e["type"], e["value"]) for e in cp.entities}
        assert ("ip", "45.33.32.156") in values and ("url", "https://mail.example/owa") in values
        assert rows["sophos"].severity == "high"


async def test_tcp_from_unknown_sender_is_closed(cleanup) -> None:  # type: ignore[no-untyped-def]
    rx = receiver.Receiver(get_sessionmaker())
    await rx.refresh()  # no route for 127.0.0.1
    server = await asyncio.start_server(rx.serve_tcp, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    r, w = await asyncio.open_connection("127.0.0.1", port)
    w.write(FGT_IPS.encode() + b"\n")
    await w.drain()
    try:  # closed by the receiver: EOF (Linux) or a reset (Windows)
        assert await asyncio.wait_for(r.read(), 5) == b""
    except ConnectionResetError:
        pass
    w.close()
    server.close()
    assert rx.stats.unknown_sender == 1 and rx.stats.received == 0
