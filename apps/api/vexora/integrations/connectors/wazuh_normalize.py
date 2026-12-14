"""Wazuh alert → VEXORA canonical alert.

Mapping decisions (documented in docs/history/phase-2-report.md):
* Severity from ``rule.level`` (0-15); the original level is preserved in
  ``source_level`` / ``source_severity`` and never overwritten.
* Signals are derived deterministically from structured fields (rule groups,
  rule ids, specific data fields). They feed the orchestrator's routing.
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from typing import Any

from vexora.integrations.connectors.base import CanonicalAlert, RawEvent

MAX_RAW_BYTES = 64 * 1024
MITRE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
ENCODED_PS_RE = re.compile(r"(?i)powershell(\.exe)?\b.*\s-(e|enc|encodedcommand)\b")


def severity_from_level(level: int | None) -> str:
    if level is None:
        return "informational"
    if level >= 15:
        return "critical"
    if level >= 12:
        return "high"
    if level >= 7:
        return "medium"
    if level >= 3:
        return "low"
    return "informational"


def _get(d: dict[str, Any], path: str) -> Any:
    cur: Any = d
    for part in path.split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(part)
    return cur


def _s(v: Any, limit: int = 512) -> str | None:
    if v is None or v == "":
        return None
    return str(v)[:limit]


def parse_time(raw: str | None) -> datetime | None:
    if not raw:
        return None
    s = raw.strip()
    # Wazuh: 2026-11-18T20:22:39.123+0700 → make the offset ISO compatible.
    m = re.match(r"^(.*[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?)([+-]\d{2})(\d{2})$", s)
    if m:
        s = f"{m.group(1)}{m.group(2)}:{m.group(3)}"
    s = s.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None  # an un-zoned timestamp is unreliable; caller falls back
    return dt.astimezone(UTC)


def _category(groups: set[str]) -> str:
    if groups & {
        "authentication_failed",
        "authentication_failures",
        "authentication_success",
        "win_authentication_failed",
        "sshd",
        "pam",
        "invalid_login",
    }:
        return "authentication"
    if groups & {"virustotal", "malware", "rootcheck", "yara"}:
        return "malware"
    if groups & {"sysmon_event1", "sysmon_eid1_detections", "process_creation", "audit_command"}:
        return "process_execution"
    if groups & {"vulnerability-detector"}:
        return "vulnerability"
    if groups & {"syscheck", "syscheck_file", "syscheck_entry_modified", "syscheck_entry_added"}:
        return "data_access"
    if groups & {"web", "attack", "ids", "suricata", "firewall", "web_scan"}:
        return "network"
    return "other"


def _signals(groups: set[str], rule_id: str | None, doc: dict[str, Any]) -> list[str]:
    s: list[str] = []
    if groups & {"authentication_failures"} or rule_id in {"5712", "5720", "5763", "60204"}:
        s.append("brute_force")
    if rule_id in {"40112"}:  # multiple failed logins followed by a success (Wazuh ruleset)
        s.append("successful_login_after_failures")
    cmd = _s(_get(doc, "data.win.eventdata.commandLine"), 4096) or ""
    if ENCODED_PS_RE.search(cmd):
        s.append("encoded_powershell")
    if groups & {"virustotal"} and str(_get(doc, "data.virustotal.malicious") or "") == "1":
        s.append("malware_detected")
    if groups & {"rootcheck"}:
        s.append("malware_detected")
    user = (
        _s(_get(doc, "data.win.eventdata.targetUserName")) or _s(_get(doc, "data.dstuser")) or ""
    ).lower()
    if user in {"administrator", "admin", "root"}:
        s.append("privileged_account")
    return list(dict.fromkeys(s))


def _entities(doc: dict[str, Any]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []

    def add(t: str, v: Any) -> None:
        val = _s(v)
        if val and {"type": t, "value": val} not in out:
            out.append({"type": t, "value": val})

    add("host", _get(doc, "agent.name"))
    add("ip", _get(doc, "agent.ip"))
    for p in ("data.srcip", "data.dstip", "data.win.eventdata.ipAddress"):
        ip = _get(doc, p)
        if ip not in (None, "", "-", "::1", "127.0.0.1"):
            add("ip", ip)
    for p in (
        "data.srcuser",
        "data.dstuser",
        "data.win.eventdata.targetUserName",
        "data.win.eventdata.subjectUserName",
    ):
        u = _get(doc, p)
        if u not in (None, "", "-", "SYSTEM"):
            add("user", u)
    add("process", _get(doc, "data.win.eventdata.image"))
    for p in ("syscheck.sha256_after", "data.virustotal.source.sha1"):
        add("file_hash", _get(doc, p))
    return out[:50]


def normalize(event: RawEvent, *, product: str, time_field: str = "timestamp") -> CanonicalAlert:
    doc = event.document
    rule = doc.get("rule") or {}
    level_raw = rule.get("level")
    try:
        level: int | None = int(level_raw) if level_raw is not None else None
    except (TypeError, ValueError):
        level = None
    groups = {str(g) for g in (rule.get("groups") or [])}
    rule_id = _s(rule.get("id"), 64)
    mitre = rule.get("mitre") or {}
    techniques = [t for t in (mitre.get("id") or []) if isinstance(t, str) and MITRE_RE.match(t)]
    tactics = [str(t)[:64] for t in (mitre.get("tactic") or [])]

    raw_time = _s(_get(doc, time_field), 64)
    event_time = parse_time(raw_time)
    extra: dict[str, Any] = {}
    if event_time is None:
        # Keep the alert, but mark the timestamp as unreliable instead of inventing one.
        fallback = event.sort[0] if event.sort and isinstance(event.sort[0], int) else None
        event_time = datetime.fromtimestamp(fallback / 1000, UTC) if fallback else datetime.now(UTC)
        extra["timestamp_reliable"] = False

    raw_json = json.dumps(doc, default=str)
    truncated = len(raw_json.encode()) > MAX_RAW_BYTES
    raw = (
        doc
        if not truncated
        else {
            "_truncated": True,
            "full_log": _s(doc.get("full_log"), 8000),
            "rule": rule,
            "agent": doc.get("agent"),
        }
    )
    title = _s(rule.get("description"), 500) or f"Wazuh rule {rule_id or 'unknown'}"
    return CanonicalAlert(
        source_vendor="wazuh",
        source_product=product,
        source_event_id=event.source_event_id,
        source_ref=event.source_ref,
        source_alert_id=_s(doc.get("id"), 128),
        event_time=event_time,
        event_time_raw=raw_time,
        severity=severity_from_level(level),
        source_severity=f"level {level}" if level is not None else "unknown",
        source_level=level,
        title=title,
        rule_id=rule_id,
        rule_groups=sorted(groups),
        category=_category(groups),
        signals=_signals(groups, rule_id, doc),
        mitre_techniques=techniques[:20],
        mitre_tactics=tactics[:20],
        entities=_entities(doc),
        asset=_s(_get(doc, "agent.name"), 255),
        raw=raw,
        raw_truncated=truncated,
        extra=extra,
    )
