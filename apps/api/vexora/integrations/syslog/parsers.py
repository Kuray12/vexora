"""Parse firewall syslog messages into the documents the alert normalisers expect.

Every parser takes the decoded message (with or without an RFC 3164 / RFC 5424 header) and
returns ``Parsed`` for a security event worth importing, or ``None`` for anything else
(traffic, system and configuration logs are not imported). Parsers never raise on bad input.

Document shapes match the API-based importers, so the same normalisers (and the same event
ids, hence de-duplication across API and syslog) apply:

- FortiGate: ``key=value`` logs, ``type=utm`` with subtype ``ips`` / ``virus`` / ``anomaly``.
- PAN-OS: CSV THREAT logs (field order of the PAN-OS syslog field description).
- Huawei USG / HiSecEngine: ``%%01IPS/4/DETECT`` and ``%%01AV/4/VIRUS`` logs.
- CEF (ArcSight) and LEEF (QRadar): any vendor that can send them (Check Point, Sophos,
  Cisco, SonicWall, Juniper, WatchGuard, F5, Imperva, Forcepoint, …).
"""

from __future__ import annotations

import csv
import hashlib
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from zoneinfo import ZoneInfo

MAX_MESSAGE = 64 * 1024
RANK = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class Parsed:
    event_id: str
    severity: str
    document: dict[str, Any]
    time_ms: int | None = None


def decode(raw: bytes) -> str:
    text = raw[:MAX_MESSAGE].decode("utf-8", errors="replace")
    text = text.lstrip("﻿").strip("\x00\r\n ")
    return text.replace("﻿", "", 1)


_PRI = re.compile(r"^<(\d{1,3})>")


def strip_pri(text: str) -> str:
    return _PRI.sub("", text, count=1)


def _digest(*parts: str) -> str:
    return hashlib.sha256("\x1f".join(parts).encode()).hexdigest()[:32]


def _sev_word(v: Any, default: str = "medium") -> str:
    w = str(v or "").strip().lower()
    return {
        "info": "informational",
        "information": "informational",
        "warning": "medium",
        "notice": "low",
        "emergency": "critical",
        "alert": "critical",
        "error": "high",
        "very-high": "critical",
        "very high": "critical",
        "unknown": default,
    }.get(w, w if w in RANK else default)


def _sev_number(n: int) -> str:
    """CEF / LEEF 0-10 scale."""
    return "critical" if n >= 9 else "high" if n >= 7 else "medium" if n >= 4 else "low"


def epoch_ms(value: Any) -> int | None:
    """Epoch in s, ms, µs or ns (FortiOS uses ns since 6.2) → ms."""
    s = str(value or "").strip()
    if not s.isdigit():
        return None
    n = int(s)
    for limit, div in ((10**17, 10**6), (10**14, 10**3), (10**11, 1)):
        if n >= limit:
            return n // div
    return n * 1000 if n > 10**8 else None


# --------------------------------------------------------------------------- FortiGate

_KV = re.compile(r'([A-Za-z_][\w-]*)=("(?:[^"\\]|\\.)*"|\S*)')
FGT_SUBTYPES = ("ips", "virus", "anomaly")


def _kv(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in _KV.findall(text):
        if v.startswith('"') and v.endswith('"') and len(v) >= 2:
            v = v[1:-1].replace('\\"', '"')
        out.setdefault(k, v)
    return out


def _fgt_time(d: dict[str, str]) -> int | None:
    ms = epoch_ms(d.get("eventtime"))
    if ms:
        return ms
    date, time_ = d.get("date"), d.get("time")
    if not (date and time_):
        return None
    try:
        dt = datetime.strptime(f"{date} {time_}", "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None
    tz = d.get("tz", "")
    m = re.fullmatch(r"([+-])(\d{2}):?(\d{2})", tz)
    if not m:
        return None  # local time without a zone: use the receive time instead
    sign = 1 if m.group(1) == "+" else -1
    offset = sign * (int(m.group(2)) * 3600 + int(m.group(3)) * 60)
    return int((dt.replace(tzinfo=UTC).timestamp() - offset) * 1000)


def fortigate(text: str) -> Parsed | None:
    i = text.find("date=")
    j = text.find("logid=")
    start = min(x for x in (i, j, len(text)) if x >= 0)
    d = _kv(text[start:])
    if d.get("type") != "utm" or d.get("subtype") not in FGT_SUBTYPES:
        return None
    sub = d["subtype"]
    ts = _fgt_time(d)
    doc: dict[str, Any] = {**d, "_subtype": sub, "_format": "fortigate"}
    if ts:
        doc["_metadata"] = {"timestamp": ts}
    sev = "high" if sub == "virus" else _sev_word(d.get("crlevel") or d.get("severity"))
    eid = f"fgt/{d.get('devid')}/{d.get('logid')}/{d.get('eventtime')}/{d.get('sessionid')}"
    if not d.get("eventtime"):
        eid = f"fgt/{d.get('devid')}/{_digest(text)}"
    return Parsed(eid, sev, doc, ts)


# --------------------------------------------------------------------------- PAN-OS

# PAN-OS syslog THREAT log, first 37 fields, named like the XML API log entries.
PAN_THREAT_FIELDS = (
    "future_use1",
    "receive_time",
    "serial",
    "type",
    "subtype",
    "future_use2",
    "time_generated",
    "src",
    "dst",
    "natsrc",
    "natdst",
    "rule",
    "srcuser",
    "dstuser",
    "app",
    "vsys",
    "from",
    "to",
    "inbound_if",
    "outbound_if",
    "logset",
    "future_use3",
    "sessionid",
    "repeatcnt",
    "sport",
    "dport",
    "natsport",
    "natdport",
    "flags",
    "proto",
    "action",
    "misc",
    "threatid",
    "category",
    "severity",
    "direction",
    "seqno",
)
_PAN_START = re.compile(r"(?:^|[\s,])(\d*),(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}),([^,]*),([A-Z]+),")


def panos(text: str, tz: str = "UTC") -> Parsed | None:
    m = _PAN_START.search(text)
    if not m or m.group(4) != "THREAT":
        return None
    line = text[m.start(1) :]
    try:
        row = next(csv.reader([line]))
    except (csv.Error, StopIteration):
        return None
    if len(row) < len(PAN_THREAT_FIELDS):
        return None
    doc: dict[str, Any] = dict(zip(PAN_THREAT_FIELDS, row, strict=False))
    doc = {k: v for k, v in doc.items() if not k.startswith("future_use")}
    doc["_format"] = "panos"
    try:
        local = datetime.strptime(doc["receive_time"], "%Y/%m/%d %H:%M:%S")
        ts: int | None = int(local.replace(tzinfo=ZoneInfo(tz)).timestamp() * 1000)
    except (ValueError, KeyError):
        ts = None
    eid = f"panos/{doc.get('serial')}/{doc.get('seqno')}"
    return Parsed(eid, _sev_word(doc.get("severity")), doc, ts)


# --------------------------------------------------------------------------- Huawei USG

_HW = re.compile(
    r"(?P<host>\S+)?\s*%%\d*(?P<mod>IPS|AV)/(?P<lvl>\d)/(?P<name>[A-Z_]+)\(\w\)(?:\[\d+\])?:"
    r"(?P<text>[^(]*)\((?P<kv>.*)\)\s*$",
    re.S,
)
_HW_KV = re.compile(r'(\w+)=("[^"]*"|[^,]*)')


def huawei(text: str) -> Parsed | None:
    m = _HW.search(text)
    if not m:
        return None
    kv = {k: v.strip().strip('"') for k, v in _HW_KV.findall(m.group("kv"))}
    mod = m.group("mod")
    if mod == "IPS" and m.group("name") != "DETECT":
        return None
    if mod == "AV" and m.group("name") != "VIRUS":
        return None
    doc: dict[str, Any] = {
        **kv,
        "_module": mod,
        "_event": m.group("name"),
        "_message": m.group("text").strip()[:300],
        "_device": (m.group("host") or "")[:120],
        "_format": "huawei",
    }
    sev = "high" if mod == "AV" else _sev_word(kv.get("Severity"))
    return Parsed(f"huawei/{_digest(text)}", sev, doc, None)


# --------------------------------------------------------------------------- CEF / LEEF


def _split_header(text: str, n: int) -> list[str] | None:
    """Split the first n pipe-separated fields (``\\|`` is a literal pipe)."""
    parts: list[str] = []
    cur, i = [], 0
    while i < len(text) and len(parts) < n:
        ch = text[i]
        if ch == "\\" and i + 1 < len(text) and text[i + 1] in "|\\":
            cur.append(text[i + 1])
            i += 2
            continue
        if ch == "|":
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
        i += 1
    if len(parts) < n:
        return None
    parts.append(text[i:])
    return parts


_CEF_KEY = re.compile(r"(?:^|(?<=\s))([A-Za-z0-9_.\[\]-]+)=")


def _cef_ext(ext: str) -> dict[str, str]:
    keys = [m for m in _CEF_KEY.finditer(ext) if not (m.start(1) and ext[m.start(1) - 1] == "\\")]
    out: dict[str, str] = {}
    for idx, m in enumerate(keys):
        end = keys[idx + 1].start() if idx + 1 < len(keys) else len(ext)
        val = ext[m.end() : end].strip()
        val = val.replace("\\=", "=").replace("\\n", "\n").replace("\\\\", "\\")
        out.setdefault(m.group(1), val)
    return out


def _num_sev(v: str) -> str:
    v = v.strip()
    if v.isdigit():
        return _sev_number(int(v))
    return _sev_word(v)


def cef(text: str) -> Parsed | None:
    i = text.find("CEF:")
    if i < 0:
        return None
    parts = _split_header(text[i + 4 :], 7)
    if parts is None:
        return None
    _ver, dvendor, dproduct, dversion, sig, name, sev, ext = parts
    e = _cef_ext(ext)
    doc: dict[str, Any] = {
        **e,
        "_format": "cef",
        "device_vendor": dvendor[:80],
        "device_product": dproduct[:80],
        "device_version": dversion[:40],
        "signature_id": sig[:128],
        "name": name[:300],
        "severity": sev[:20],
    }
    ts = epoch_ms(e.get("rt"))
    ext_id = e.get("externalId") or e.get("eventId")
    eid = f"cef/{dvendor}/{dproduct}/{ext_id}" if ext_id else f"cef/{_digest(text[i:])}"
    return Parsed(eid[:256], _num_sev(sev), doc, ts)


def leef(text: str) -> Parsed | None:
    i = text.find("LEEF:")
    if i < 0:
        return None
    head = text[i + 5 :]
    version = head.split("|", 1)[0]
    two = version.startswith("2")
    parts = _split_header(head, 6 if two else 5)
    if parts is None:
        return None
    dvendor, dproduct, dversion, event_id = parts[1:5]
    attrs = parts[-1]
    delim = "\t"
    if two:
        d = parts[5]
        if d.lower().startswith(("x", "0x")):
            try:
                delim = chr(int(d.lower().lstrip("0").lstrip("x"), 16))
            except ValueError:
                delim = "\t"
        elif d:
            delim = d[0]
    kv: dict[str, str] = {}
    for item in attrs.split(delim):
        if "=" in item:
            k, v = item.split("=", 1)
            kv.setdefault(k.strip(), v.strip())
    doc: dict[str, Any] = {
        **kv,
        "_format": "leef",
        "device_vendor": dvendor[:80],
        "device_product": dproduct[:80],
        "device_version": dversion[:40],
        "signature_id": event_id[:128],
        "name": (kv.get("name") or kv.get("msg") or event_id)[:300],
        "severity": kv.get("sev", ""),
    }
    ts = epoch_ms(kv.get("devTime"))
    return Parsed(f"leef/{_digest(text[i:])}", _num_sev(kv.get("sev", "")), doc, ts)


def generic(text: str) -> Parsed | None:
    return cef(text) if "CEF:" in text else leef(text) if "LEEF:" in text else None


PARSERS = {"fortinet": fortigate, "paloalto": panos, "huawei": huawei, "syslog": generic}


def parse(vendor: str, raw: bytes, *, tz: str = "UTC") -> Parsed | None:
    text = strip_pri(decode(raw))
    if not text:
        return None
    try:
        if vendor == "paloalto":
            return panos(text, tz)
        fn = PARSERS.get(vendor)
        return fn(text) if fn else None
    except Exception:  # a malformed message must never stop the receiver
        return None
