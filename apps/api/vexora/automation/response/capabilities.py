"""Vendor-neutral response capabilities.

Playbooks and analysts ask for a capability ("contain this host", "block this IP"); every
enabled connector that implements it can carry it out. A capability's target is validated
here, before any vendor is contacted.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any

from vexora.api.errors import ValidationFailed

HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")
HASH_LEN = {32: "md5", 40: "sha1", 64: "sha256"}
INCIDENT_RE = re.compile(r"^[A-Za-z0-9-]{8,64}$")
USER_RE = re.compile(r"^[A-Za-z0-9._%+'-]{1,128}(@[A-Za-z0-9.-]{1,253})?$")
MAX_DURATION_MIN = 30 * 24 * 60


@dataclass(frozen=True)
class Capability:
    key: str
    label: str
    target_type: str  # host | ip | hash | edr_incident | user
    description: str
    reverse: str | None = None
    kinds: tuple[str, ...] = ("edr",)
    params: dict[str, str] = field(default_factory=dict)
    disruptive: bool = True


CAPABILITIES: dict[str, Capability] = {
    c.key: c
    for c in (
        Capability(
            "edr.contain_host",
            "Contain host",
            "host",
            "Isolate the host from the network through the EDR agent (the EDR console stays "
            "connected).",
            reverse="edr.release_host",
        ),
        Capability(
            "edr.release_host",
            "Release host",
            "host",
            "Lift network containment of the host.",
            reverse="edr.contain_host",
            disruptive=False,
        ),
        Capability(
            "edr.block_hash",
            "Block file hash",
            "hash",
            "Prevent execution of the file on every endpoint the EDR protects.",
            reverse="edr.unblock_hash",
        ),
        Capability(
            "edr.unblock_hash",
            "Unblock file hash",
            "hash",
            "Remove the hash from the EDR blocklist.",
            reverse="edr.block_hash",
            disruptive=False,
        ),
        Capability(
            "edr.isolate_incident_workload",
            "Isolate incident workload",
            "edr_incident",
            "Isolate the workload of an incident raised by the EDR itself (by incident ID).",
        ),
        Capability(
            "network.block_ip",
            "Block IP address",
            "ip",
            "Block traffic from/to the IP on the firewall.",
            reverse="network.unblock_ip",
            kinds=("network", "edr"),
            params={"duration_minutes": "Optional; the block is lifted automatically afterwards"},
        ),
        Capability(
            "identity.disable_user",
            "Disable user account",
            "user",
            "Block sign-in for the account in the identity provider (Entra ID: account "
            "disabled; Okta: user suspended). Existing sessions may stay valid until revoked.",
            reverse="identity.enable_user",
            kinds=("identity",),
        ),
        Capability(
            "identity.enable_user",
            "Re-enable user account",
            "user",
            "Allow the account to sign in again.",
            reverse="identity.disable_user",
            kinds=("identity",),
            disruptive=False,
        ),
        Capability(
            "identity.revoke_sessions",
            "Revoke sessions",
            "user",
            "Sign the user out everywhere: invalidate refresh tokens and session cookies, so "
            "stolen tokens stop working. The user can sign in again with valid credentials.",
            kinds=("identity",),
        ),
        Capability(
            "forensics.collect_triage",
            "Collect forensic triage",
            "host",
            "Collect a triage package from the endpoint through Velociraptor (Windows: KAPE "
            "SANS triage, processes, network connections; Linux: processes, network, users, "
            "cron). Read-only on the endpoint; the files are stored on the Velociraptor server.",
            kinds=("forensics",),
            disruptive=False,
        ),
        Capability(
            "forensics.yara_scan",
            "YARA scan of processes",
            "host",
            "Scan the running processes of a Windows endpoint with a YARA rule you provide.",
            kinds=("forensics",),
            params={"yara_rule": "YARA rule text (required)"},
            disruptive=False,
        ),
        Capability(
            "forensics.collect_artifacts",
            "Collect artifacts",
            "host",
            "Collect read-only built-in artifacts (processes, services, scheduled tasks, "
            "prefetch, users, network connections) from the endpoint.",
            kinds=("forensics",),
            params={"artifacts": "List of artifacts from the allowlist (required)"},
            disruptive=False,
        ),
        Capability(
            "network.unblock_ip",
            "Unblock IP address",
            "ip",
            "Remove the IP from the firewall block list.",
            reverse="network.block_ip",
            kinds=("network", "edr"),
            disruptive=False,
        ),
    )
}


def validate_target(cap: Capability, target: str, params: dict[str, Any]) -> tuple[str, dict]:  # type: ignore[type-arg]
    """Return the normalised target and params, or raise ValidationFailed."""
    t = (target or "").strip()
    out: dict[str, Any] = {}
    if cap.target_type == "host":
        if not HOST_RE.match(t):
            raise ValidationFailed(f"'{t[:80]}' is not a valid host name.")
    elif cap.target_type == "ip":
        try:
            # ::ffff:a.b.c.d is the IPv4 address a.b.c.d: check and emit it as IPv4 so the
            # protected-range guard and the firewall see the same address.
            ip = canonical_ip(ipaddress.ip_address(t))
        except ValueError as exc:
            raise ValidationFailed(f"'{t[:80]}' is not an IP address.") from exc
        if (
            ip.is_loopback
            or ip.is_multicast
            or ip.is_unspecified
            or ip.is_link_local
            or ip.is_reserved
        ):
            raise ValidationFailed(f"{ip} cannot be blocked (loopback, multicast or reserved).")
        if ip.is_private and cap.key == "network.block_ip" and not params.get("allow_internal"):
            raise ValidationFailed(
                f"{ip} is an internal address. Blocking it can cut off your own systems; "
                "confirm 'allow internal' if that is intended."
            )
        t = str(ip)
        if ip.is_private:
            out["allow_internal"] = True
    elif cap.target_type == "hash":
        t = t.lower()
        if len(t) not in HASH_LEN or not all(c in "0123456789abcdef" for c in t):
            raise ValidationFailed("A file hash must be MD5, SHA-1 or SHA-256 (hex).")
    elif cap.target_type == "user":
        if not USER_RE.match(t):
            raise ValidationFailed(
                "Enter the user principal name / login (e.g. a.user@example.com)."
            )
        t = t.lower()
    elif cap.target_type == "edr_incident":
        if not INCIDENT_RE.match(t):
            raise ValidationFailed("Enter the EDR's incident ID.")
    if cap.key == "forensics.yara_scan":
        rule = str(params.get("yara_rule") or "").strip()
        if not re.search(r"\brule\s+\w+", rule) or len(rule) > 50_000:
            raise ValidationFailed(
                "Provide a YARA rule (text with at least one 'rule name { ... }')."
            )
        out["yara_rule"] = rule
    if cap.key == "forensics.collect_artifacts":
        from vexora.automation.forensics.velociraptor import ALLOWED_ARTIFACTS

        arts = params.get("artifacts") or []
        if isinstance(arts, str):
            arts = [a.strip() for a in arts.split(",") if a.strip()]
        bad = [a for a in arts if a not in ALLOWED_ARTIFACTS]
        if not arts or bad or len(arts) > 10:
            raise ValidationFailed(
                "Choose 1 to 10 artifacts from the allowlist: " + ", ".join(ALLOWED_ARTIFACTS)
            )
        out["artifacts"] = list(dict.fromkeys(arts))
    if "duration_minutes" in cap.params and params.get("duration_minutes") not in (None, "", 0):
        try:
            d = int(params["duration_minutes"])
        except (TypeError, ValueError) as exc:
            raise ValidationFailed("duration_minutes must be a number.") from exc
        if not 5 <= d <= MAX_DURATION_MIN:
            raise ValidationFailed("Duration must be between 5 minutes and 30 days.")
        out["duration_minutes"] = d
    return t, out


def canonical_ip(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """IPv4-mapped IPv6 (::ffff:a.b.c.d) as its IPv4 address; anything else unchanged.

    IPv4-compatible (::a.b.c.d) and NAT64 (64:ff9b::/96) forms are refused as reserved by
    validate_target, so they need no mapping here.
    """
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def canonical_ip_str(value: str) -> str:
    """``value`` with an IPv4-mapped address rewritten as IPv4; non-IPs are returned unchanged."""
    try:
        return str(canonical_ip(ipaddress.ip_address(value.strip())))
    except ValueError:
        return value


def in_networks(ip: str, cidrs: str | None) -> bool:
    try:
        addr = canonical_ip(ipaddress.ip_address(ip.strip()))
    except ValueError:
        return False
    for part in (cidrs or "").replace(",", " ").split():
        try:
            if addr in ipaddress.ip_network(part, strict=False):
                return True
        except ValueError:
            continue
    return False
