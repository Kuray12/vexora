"""Response connector catalogue: EDR / XDR, network security and identity providers.

These connectors act on approved response actions. Some can also import alerts (opt-in):
from the product's API, or, for firewalls, from syslog messages the device sends to the
VEXORA syslog receiver. Otherwise the worker re-runs their connection test every interval
so the health shown in the UI (and checked before an action is approved) is current.
"""

from __future__ import annotations

import hashlib
import re
import uuid
from collections.abc import Callable
from dataclasses import replace
from typing import Any, ClassVar, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from vexora.automation.response import adapters as ad
from vexora.automation.response.feed.adapter import FeedAdapter
from vexora.db.base import utcnow
from vexora.integrations.connectors.vendors import (
    GUID,
    TLS_FIELDS,
    EndpointConfig,
    FieldSpec,
    SyncOptions,
    UserPassword,
    VendorSpec,
    parse_internal_networks,
    register,
)

NAME_RE = r"^[A-Za-z0-9._-]{1,63}$"


def _protected(v: str | None) -> str | None:
    return ", ".join(str(n) for n in parse_internal_networks(v)) or None if v else None


class _Protected(BaseModel):
    # Addresses that must never be blocked (your own ranges, DNS, gateways, VEXORA itself).
    protected_networks: str | None = Field(default=None, max_length=500)

    @field_validator("protected_networks")
    @classmethod
    def _nets(cls, v: str | None) -> str | None:
        return _protected(v)


Severity = Literal["informational", "low", "medium", "high", "critical"]


class _Ingestion(BaseModel):
    # Opt-in: also import this product's alerts (they may already reach you through a SIEM).
    ingest_alerts: Literal["off", "on"] = "off"
    ingest_min_severity: Severity = "medium"


class _FirewallIngestion(_Ingestion):
    # "on" pulls from the firewall API; "syslog" imports what the device sends by syslog.
    ingest_alerts: Literal["off", "on", "syslog"] = "off"
    ingest_min_severity: Severity = "high"
    syslog_sources: str | None = Field(default=None, max_length=1000)
    # "any" accepts UDP too. UDP source addresses can be forged by anyone who can reach the
    # receiver, so "tcp" (TCP or TLS) / "tls" are the safer choices when the device supports them.
    syslog_transport: Literal["any", "tcp", "tls"] = "any"

    @field_validator("syslog_sources")
    @classmethod
    def _sources(cls, v: str | None) -> str | None:
        from vexora.integrations.syslog.config import normalize_sources

        return normalize_sources(v)

    @model_validator(mode="after")
    def _syslog_needs_sources(self) -> Any:
        if self.ingest_alerts == "syslog" and not self.syslog_sources:
            raise ValueError("syslog import needs the device addresses that send (Syslog senders)")
        return self


class _SyslogOnlyIngestion(_FirewallIngestion):
    ingest_alerts: Literal["off", "syslog"] = "off"  # type: ignore[assignment]


class CrowdStrikeConfig(SyncOptions, _Ingestion):
    base_url: Literal[
        "https://api.crowdstrike.com",
        "https://api.us-2.crowdstrike.com",
        "https://api.eu-1.crowdstrike.com",
        "https://api.laggar.gcw.crowdstrike.com",
    ] = "https://api.crowdstrike.com"


class _CloudUrl(SyncOptions):
    url: str = Field(min_length=12, max_length=300)

    @field_validator("url")
    @classmethod
    def _https(cls, v: str) -> str:
        v = v.strip().rstrip("/")
        if not re.match(r"^https://[A-Za-z0-9.-]+(:\d+)?$", v):
            raise ValueError("enter the console base URL, e.g. https://xyz.sentinelone.net")
        return v


class SentinelOneConfig(_CloudUrl, _Ingestion):
    site_id: str | None = Field(default=None, pattern=r"^\d{6,24}$")

    @field_validator("site_id", mode="before")
    @classmethod
    def _blank(cls, v: Any) -> Any:
        return v or None


class AcronisConfig(_CloudUrl, _Ingestion):
    customer_id: str = Field(pattern=GUID)


class TrellixConfig(EndpointConfig, _Ingestion):
    quarantine_tag: str = Field(default="VEXORA-Quarantine", pattern=r"^[A-Za-z0-9 ._-]{1,80}$")


class WazuhARConfig(EndpointConfig, _Protected):
    agents_list: str = Field(default="all", pattern=r"^(all|\d{3,6}(,\d{3,6}){0,99})$")


class _ProtectedUsers(BaseModel):
    protected_users: str = Field(
        default="", max_length=2000, description="Accounts VEXORA never disables (patterns)"
    )


class EntraConfig(SyncOptions, _ProtectedUsers):
    tenant_id: str = Field(min_length=3, max_length=200, pattern=r"^[A-Za-z0-9.-]+$")


class OktaConfig(_CloudUrl, _ProtectedUsers):
    pass


class VelociraptorConfig(SyncOptions):
    org_id: str = Field(default="", max_length=64, pattern=r"^[A-Za-z0-9]*$")


class VelociraptorCreds(BaseModel):
    model_config = ConfigDict(extra="forbid")
    api_config: str = Field(min_length=200, max_length=20_000)


class PaloAltoConfig(EndpointConfig, _Protected, _FirewallIngestion):
    tag: str = Field(default="vexora-block", pattern=NAME_RE)
    log_timezone: str = Field(default="UTC", max_length=64)

    @field_validator("log_timezone")
    @classmethod
    def _tz(cls, v: str) -> str:
        from zoneinfo import ZoneInfo

        try:
            ZoneInfo(v.strip())
        except Exception as exc:
            raise ValueError("an IANA time zone such as Asia/Jakarta") from exc
        return v.strip()

    vsys: str | None = Field(default=None, pattern=r"^vsys\d{1,3}$")

    @field_validator("vsys", mode="before")
    @classmethod
    def _blank(cls, v: Any) -> Any:
        return v or None


class FortiGateConfig(EndpointConfig, _Protected, _FirewallIngestion):
    address_group: str = Field(default="VEXORA-BLOCK", pattern=NAME_RE)
    log_device: Literal["disk", "memory", "fortianalyzer"] = "disk"
    vdom: str = Field(default="root", pattern=NAME_RE)


_CMD_RE = re.compile(r"^[A-Za-z0-9 ._{}/-]{5,200}$")


class HuaweiConfig(SyncOptions, _Protected, _SyslogOnlyIngestion):
    """SSH CLI. The host key is pinned on first use (like an HTTPS certificate)."""

    host: str = Field(min_length=1, max_length=253, pattern=r"^[A-Za-z0-9.:-]+$")
    port: int = Field(default=22, ge=1, le=65535)
    block_command: str = "firewall blacklist item source-ip {ip} {timeout}"
    unblock_command: str = "undo firewall blacklist item source-ip {ip}"
    pinned_sha256: str | None = None
    trusted_certificate: dict[str, Any] | None = None  # {"host_key": "ssh-… AAAA…", …}

    @field_validator("block_command", "unblock_command")
    @classmethod
    def _cmd(cls, v: str) -> str:
        v = " ".join(v.split())
        if "{ip}" not in v or not _CMD_RE.match(v):
            raise ValueError("a single CLI command containing {ip} (letters, digits, spaces)")
        return v

    async def trust_on_first_use(self) -> HuaweiConfig:
        if self.pinned_sha256 and (self.trusted_certificate or {}).get("host_key"):
            return self
        import asyncssh

        from vexora.api.errors import ValidationFailed

        try:
            key = await asyncssh.get_server_host_key(self.host, self.port, connect_timeout=10)
        except (OSError, asyncssh.Error) as exc:
            raise ValidationFailed(
                f"Could not reach {self.host}:{self.port} to read its SSH host key: {exc}",
                code="certificate_unreachable",
            ) from exc
        if key is None:
            raise ValidationFailed("The device did not present an SSH host key.")
        line = key.export_public_key("openssh").decode().strip()
        return self.model_copy(
            update={
                "pinned_sha256": host_key_sha256(line),
                "trusted_certificate": {
                    "host_key": line,
                    "subject": f"SSH host key {self.host}",
                    "method": "trust_on_first_use",
                    "trusted_at": utcnow().isoformat(),
                },
            }
        )


def host_key_sha256(openssh_line: str) -> str:
    import base64

    blob = base64.b64decode(openssh_line.split()[1])
    return hashlib.sha256(blob).hexdigest()


class _FeedResponse(BaseModel):
    # "feed": approved blocks are published in a blocklist feed the firewall pulls.
    response_mode: Literal["feed", "none"] = "feed"


class _SyslogFeedConfig(SyncOptions, _Protected, _SyslogOnlyIngestion, _FeedResponse):
    ingest_alerts: Literal["off", "syslog"] = "syslog"  # type: ignore[assignment]


class FortiGateSyslogConfig(_SyslogFeedConfig):
    pass


class PaloAltoSyslogConfig(_SyslogFeedConfig):
    log_timezone: str = Field(default="UTC", max_length=64)

    @field_validator("log_timezone")
    @classmethod
    def _tz(cls, v: str) -> str:
        from zoneinfo import ZoneInfo

        try:
            ZoneInfo(v.strip())
        except Exception as exc:
            raise ValueError("an IANA time zone such as Asia/Jakarta") from exc
        return v.strip()


class HuaweiSyslogConfig(_SyslogFeedConfig):
    response_mode: Literal["feed", "none"] = "none"


class SyslogDeviceConfig(_SyslogFeedConfig):
    response_mode: Literal["feed", "none"] = "none"


class NoCredentials(BaseModel):
    model_config = ConfigDict(extra="forbid")


def _feed_adapter(vendor: str, label: str) -> Callable[[Any, Any, dict[str, Any]], FeedAdapter]:
    """Connector factory for syslog-connected devices (no credentials to pass on)."""

    def factory(cfg: Any, _credentials: Any, _kw: dict[str, Any]) -> FeedAdapter:
        return FeedAdapter(cfg, vendor, label)

    return factory


class ClientCreds(BaseModel):
    model_config = ConfigDict(extra="forbid")
    client_id: str = Field(min_length=8, max_length=200)
    client_secret: str = Field(min_length=8, max_length=500)


class ApiTokenCreds(BaseModel):
    model_config = ConfigDict(extra="forbid")
    api_token: str = Field(min_length=8, max_length=2000)


class ApiKeyCreds(BaseModel):
    model_config = ConfigDict(extra="forbid")
    api_key: str = Field(min_length=8, max_length=2000)


# --------------------------------------------------------------------------- #


def _ep(cfg: EndpointConfig) -> dict[str, Any]:
    return {
        "url": cfg.url,
        "ca_pem": cfg.ca_pem,
        "server_name": cfg.server_name,
        "pinned_sha256": cfg.pinned_sha256,
    }


async def health_check(db: Any, c: Any, *, trigger: str = "schedule", adapter: Any = None) -> Any:
    """Periodic connection test of an action connector, recorded like a sync job."""
    from datetime import timedelta

    from vexora.integrations.connectors import service as isvc
    from vexora.integrations.connectors.models import ConnectorSyncJob

    job = ConnectorSyncJob(id=uuid.uuid4(), connector_id=c.id, status="running", trigger=trigger)
    db.add(job)
    await db.commit()
    own = adapter is None
    try:
        adapter = adapter or isvc.build_adapter(c)
        res = await adapter.test_connection()
        if res.ok:
            c.health, c.consecutive_failures, c.last_error = "healthy", 0, None
            c.last_success_at = utcnow()
            job.status = "succeeded"
        else:
            failed = next((x for x in res.checks if not x.ok), None)
            msg = f"{failed.label}: {failed.detail}" if failed else "connection test failed"
            isvc._failed(c, msg)
            job.status, job.error = "failed", msg[:1000]
    except Exception as exc:
        isvc._failed(c, str(exc)[:500])
        job.status, job.error = "failed", str(exc)[:1000]
    finally:
        if own and adapter is not None:
            await adapter.aclose()
    c.last_sync_at = job.finished_at = utcnow()
    c.next_sync_at = utcnow() + timedelta(seconds=c.sync_interval_seconds)
    db.add_all([job, c])
    await db.commit()
    return job


HEALTH = [
    FieldSpec(
        "sync_interval_seconds",
        "Health check / alert import interval (seconds)",
        "number",
        target="connector",
        required=False,
        advanced=True,
        default=300,
    )
]
PROTECTED = FieldSpec(
    "protected_networks",
    "Never block (CIDR)",
    required=False,
    placeholder="10.0.0.0/8, 203.0.113.10/32",
    help="Requests to block an address in these ranges are refused (your gateways, DNS, "
    "partners, the VEXORA host).",
)
EDR, XDR, NET = "Endpoint protection (EDR)", "XDR / SIEM active response", "Firewalls"
IAM = "Identity & access management"
DFIR = "Digital forensics & incident response"
UNVERIFIED = (
    "Implemented from the vendor's API documentation; not yet validated against a live instance"
)


async def action_sync(db: Any, c: Any, *, trigger: str = "schedule", adapter: Any = None) -> Any:
    """Import alerts when the connector opted in (also proves health); else a health check."""
    from vexora.integrations.connectors import service as isvc

    spec = isvc.spec_of(c)
    mode = (c.config or {}).get("ingest_alerts")
    if spec.ingests_alerts and mode == "syslog":
        from vexora.integrations.syslog.queue import SyslogQueue

        return await isvc.sync_alerts(db, c, trigger=trigger, adapter=adapter or SyslogQueue(db, c))
    if spec.ingests_alerts and mode == "on":
        return await isvc.sync_alerts(db, c, trigger=trigger, adapter=adapter)
    return await health_check(db, c, trigger=trigger, adapter=adapter)


SYSLOG_SOURCES = FieldSpec(
    "syslog_sources",
    "Syslog senders",
    required=False,
    placeholder="192.0.2.10, 192.0.2.11",
    help="Addresses the device sends syslog from (IPs or a small CIDR). Messages from other "
    "addresses are dropped. Send to the VEXORA syslog receiver: UDP/TCP 514, or TLS 6514.",
)
SYSLOG_TRANSPORT = FieldSpec(
    "syslog_transport",
    "Syslog transport",
    "select",
    required=False,
    default="tcp",
    options=["tcp", "tls", "any"],
    option_labels={
        "tcp": "TCP or TLS only (recommended)",
        "tls": "TLS only (6514)",
        "any": "Any, including UDP",
    },
    help="UDP has no handshake, so anyone who can reach the receiver can send messages that "
    "appear to come from the device's address. Accept UDP only if the device cannot send over "
    "TCP and the network drops spoofed source addresses.",
)
INGEST_LABELS = {
    "off": "Off",
    "on": "On: pull from the product API",
    "syslog": "Syslog: the device sends its logs to VEXORA",
}


RESPONSE_MODE = FieldSpec(
    "response_mode",
    "Response actions",
    "select",
    default="feed",
    options=["feed", "none"],
    option_labels={
        "feed": "Blocklist feed: the firewall pulls the IPs VEXORA blocks",
        "none": "None: alerts only",
    },
    help="Feed: approved 'Block IP' actions are published at an HTTPS URL the firewall polls "
    "(External Dynamic List, External Block List, Network Feed, …). No firewall credentials "
    "are stored in VEXORA, but a block takes effect only at the firewall's next pull "
    "(typically 1-5 minutes), and VEXORA sees when the feed was pulled, not whether a policy "
    "uses it.",
)
API_NOTE = (
    "Instant blocking through the firewall's management API, plus optional alert import by "
    "API or syslog. Needs an API account and HTTPS access from VEXORA to the firewall."
)
FEED_NOTE = (
    "No firewall credentials in VEXORA and no access to the firewall's management interface. "
    "Alerts arrive by syslog; approved blocks are published in a blocklist feed the firewall "
    "pulls, so they take effect at its next pull (typically 1-5 minutes), not instantly."
)
FEED_SETUP = [
    "Response actions by feed: after saving, open the connector and generate the feed "
    "credentials (URL, username, password; the password is shown once).",
]


def _mode(default: str) -> FieldSpec:
    """The response-mode field with a per-vendor default."""
    return replace(RESPONSE_MODE, default=default)


def _ingest(
    default: str,
    extra: list[FieldSpec] | None = None,
    modes: tuple[str, ...] = ("off", "on"),
    default_mode: str = "off",
) -> list[FieldSpec]:
    syslog = "syslog" in modes
    return [
        FieldSpec(
            "ingest_alerts",
            "Import alerts into VEXORA",
            "select",
            default=default_mode,
            options=list(modes),
            option_labels={m: INGEST_LABELS[m] for m in modes},
            help="Also import this product's alerts for analysis. Leave off if they already "
            "reach VEXORA through your SIEM (they would be duplicated)."
            + (
                " Syslog imports threat / IPS / antivirus events only, not traffic logs."
                if syslog
                else ""
            ),
        ),
        *([SYSLOG_SOURCES, SYSLOG_TRANSPORT] if syslog else []),
        FieldSpec(
            "ingest_min_severity",
            "Import from severity",
            "select",
            default=default,
            options=["informational", "low", "medium", "high", "critical"],
        ),
        *(extra or []),
        FieldSpec(
            "initial_lookback_hours",
            "First import window (hours)",
            "number",
            required=False,
            advanced=True,
            default=24,
        ),
        FieldSpec(
            "orchestrate_min_severity",
            "Start AI investigation from severity",
            "select",
            required=False,
            advanced=True,
            default="medium",
            options=["critical", "high", "medium", "low", "informational", "none"],
        ),
        FieldSpec(
            "max_runs_per_sync",
            "Max investigations per sync",
            "number",
            required=False,
            advanced=True,
            default=100,
        ),
    ]


def _spec(**kw: Any) -> VendorSpec:
    ingest = kw.pop("ingest", None)
    fields = [*kw.pop("fields"), *(ingest or [])]
    return VendorSpec(
        sync=action_sync,
        sync_fields=HEALTH,
        validation=UNVERIFIED,
        ingests_alerts=ingest is not None,
        fields=fields,
        **kw,
    )


SPECS = [
    _spec(
        ingest=_ingest("medium"),
        vendor="crowdstrike",
        capabilities=ad.CrowdStrikeFalcon.CAPABILITIES,
        product="falcon",
        label="CrowdStrike Falcon",
        kind="edr",
        category=EDR,
        endpoint=False,
        description="Contain / release hosts; block or unblock file hashes (custom IOCs).",
        config_model=CrowdStrikeConfig,
        credentials_model=ClientCreds,
        fields=[
            FieldSpec(
                "base_url",
                "Cloud region",
                "select",
                default="https://api.crowdstrike.com",
                options=list(CrowdStrikeConfig.model_fields["base_url"].annotation.__args__),
            ),  # type: ignore[union-attr]
            FieldSpec("client_id", "Client ID", target="credentials"),
            FieldSpec("client_secret", "Client secret", "password", target="credentials"),
        ],
        factory=lambda cfg, cr, kw: ad.CrowdStrikeFalcon(
            base_url=cfg.base_url,
            client_id=cr.client_id,
            client_secret=cr.client_secret,
            min_severity=cfg.ingest_min_severity,
            **kw,
        ),
        setup=[
            "Falcon console → Support → API clients and keys: create a client with "
            "Hosts (read, write), IOC Management (read, write) and, to import alerts, "
            "Alerts (read)."
        ],
    ),
    _spec(
        ingest=_ingest("medium"),
        vendor="sentinelone",
        capabilities=ad.SentinelOne.CAPABILITIES,
        product="singularity",
        label="SentinelOne",
        kind="edr",
        category=EDR,
        endpoint=False,
        description="Disconnect / reconnect agents from the network; SHA-1 blocklist.",
        config_model=SentinelOneConfig,
        credentials_model=ApiTokenCreds,
        fields=[
            FieldSpec(
                "url", "Console URL", "url", placeholder="https://yourtenant.sentinelone.net"
            ),
            FieldSpec(
                "api_token",
                "API token",
                "password",
                target="credentials",
                help="Service user with 'Disconnect from network' and Blocklist permissions.",
            ),
            FieldSpec(
                "site_id",
                "Site ID",
                required=False,
                advanced=True,
                help="Limit host lookups and blocklist entries to one site.",
            ),
        ],
        factory=lambda cfg, cr, kw: ad.SentinelOne(
            url=cfg.url,
            api_token=cr.api_token,
            site_id=cfg.site_id,
            min_severity=cfg.ingest_min_severity,
            **kw,
        ),
        setup=[
            "Settings → Users → Service users: create one with a token (Site or Account scope)."
        ],
    ),
    _spec(
        ingest=_ingest("medium"),
        vendor="trellix",
        capabilities=ad.TrellixEPO.CAPABILITIES,
        product="epo",
        label="Trellix ePO",
        kind="edr",
        category=EDR,
        description="Quarantine / release systems by applying a tag your quarantine policy "
        "is assigned to.",
        config_model=TrellixConfig,
        credentials_model=UserPassword,
        fields=[
            FieldSpec("url", "ePO URL", "url", placeholder="https://epo.example:8443"),
            FieldSpec("username", "Username", target="credentials"),
            FieldSpec("password", "Password", "password", target="credentials"),
            FieldSpec(
                "quarantine_tag",
                "Quarantine tag",
                default="VEXORA-Quarantine",
                help="Create this tag in ePO and assign it your network quarantine policy "
                "(e.g. an Endpoint Security Firewall 'quarantine' policy).",
            ),
            *TLS_FIELDS,
        ],
        factory=lambda cfg, cr, kw: ad.TrellixEPO(
            **_ep(cfg),
            username=cr.username,
            password=cr.password,
            quarantine_tag=cfg.quarantine_tag,
            min_severity=cfg.ingest_min_severity,
            **kw,
        ),
        setup=[
            "Create an ePO user with 'Apply, exclude and clear tags' and 'Wake up agents'.",
            "Create the quarantine tag and its policy assignment rule.",
        ],
    ),
    _spec(
        ingest=_ingest("medium"),
        vendor="acronis",
        capabilities=ad.AcronisEDR.CAPABILITIES,
        product="cyber-protect",
        label="Acronis Cyber Protect Cloud",
        kind="edr",
        category=EDR,
        endpoint=False,
        description="Isolate the workload of an Acronis EDR incident (by incident ID). "
        "Reconnecting is done in the Acronis console.",
        config_model=AcronisConfig,
        credentials_model=ClientCreds,
        fields=[
            FieldSpec("url", "Data center URL", "url", placeholder="https://eu8.acronis.cloud"),
            FieldSpec("customer_id", "Customer tenant ID", placeholder="UUID"),
            FieldSpec("client_id", "API client ID", target="credentials"),
            FieldSpec("client_secret", "API client secret", "password", target="credentials"),
        ],
        factory=lambda cfg, cr, kw: ad.AcronisEDR(
            url=cfg.url,
            customer_id=cfg.customer_id,
            client_id=cr.client_id,
            client_secret=cr.client_secret,
            min_severity=cfg.ingest_min_severity,
            **kw,
        ),
        setup=[
            "Management portal → Settings → API clients: create a client for the partner "
            "tenant that manages the customer."
        ],
    ),
    _spec(
        vendor="wazuh",
        capabilities=ad.WazuhActiveResponse.CAPABILITIES,
        product="active-response",
        label="Wazuh active response",
        kind="edr",
        category=XDR,
        description="Block an IP on selected agents with the firewall-drop active response "
        "(Wazuh manager API, port 55000).",
        config_model=WazuhARConfig,
        credentials_model=UserPassword,
        fields=[
            FieldSpec("url", "Manager API URL", "url", placeholder="https://wazuh-manager:55000"),
            FieldSpec("username", "API user", target="credentials"),
            FieldSpec("password", "Password", "password", target="credentials"),
            FieldSpec(
                "agents_list",
                "Enforce on agents",
                default="all",
                help="'all' or agent IDs, e.g. 001,002.",
            ),
            PROTECTED,
            *TLS_FIELDS,
        ],
        factory=lambda cfg, cr, kw: ad.WazuhActiveResponse(
            **_ep(cfg),
            username=cr.username,
            password=cr.password,
            agents_list=cfg.agents_list,
            **kw,
        ),
        setup=[
            "Use an API user allowed to run active-response:command and agent:read.",
            "firewall-drop must be enabled on the agents (default Wazuh AR script).",
        ],
    ),
    _spec(
        ingest=_ingest(
            "high",
            [
                FieldSpec(
                    "log_timezone",
                    "Firewall time zone",
                    default="UTC",
                    advanced=True,
                    help="IANA zone of the firewall clock, e.g. Asia/Jakarta "
                    "(threat log times are local).",
                )
            ],
            modes=("off", "on", "syslog"),
        ),
        vendor="paloalto",
        capabilities=ad.PaloAltoPanOS.CAPABILITIES,
        product="pan-os",
        method="XML API",
        method_note=API_NOTE,
        label="Palo Alto Networks (PAN-OS)",
        kind="network",
        category=NET,
        description="Block / unblock IPs by tagging them for a dynamic address group "
        "(no commit needed; optional automatic expiry on the firewall).",
        config_model=PaloAltoConfig,
        credentials_model=ApiKeyCreds,
        fields=[
            FieldSpec("url", "Firewall / Panorama URL", "url", placeholder="https://fw.example"),
            FieldSpec("api_key", "API key", "password", target="credentials"),
            FieldSpec("tag", "Block tag", default="vexora-block"),
            FieldSpec("vsys", "Virtual system", required=False, advanced=True, placeholder="vsys1"),
            PROTECTED,
            *TLS_FIELDS,
        ],
        factory=lambda cfg, cr, kw: ad.PaloAltoPanOS(
            **_ep(cfg),
            api_key=cr.api_key,
            tag=cfg.tag,
            vsys=cfg.vsys,
            min_severity=cfg.ingest_min_severity,
            log_timezone=cfg.log_timezone,
            **kw,
        ),
        setup=[
            "Create a dynamic address group matching the tag and a deny rule that uses it "
            "(source and destination).",
            "Admin role with XML API 'User-ID Agent' and 'Operational Requests'; generate "
            "its API key.",
        ],
    ),
    _spec(
        ingest=_ingest(
            "high",
            [
                FieldSpec(
                    "log_device",
                    "Log source",
                    "select",
                    default="disk",
                    options=["disk", "memory", "fortianalyzer"],
                    advanced=True,
                )
            ],
            modes=("off", "on", "syslog"),
        ),
        vendor="fortinet",
        capabilities=ad.FortiGate.CAPABILITIES,
        product="fortigate",
        method="REST API",
        method_note=API_NOTE,
        label="Fortinet FortiGate",
        kind="network",
        category=NET,
        description="Block / unblock IPs by adding an address object to a block group.",
        config_model=FortiGateConfig,
        credentials_model=ApiTokenCreds,
        fields=[
            FieldSpec("url", "FortiGate URL", "url", placeholder="https://fgt.example"),
            FieldSpec("api_token", "REST API token", "password", target="credentials"),
            FieldSpec("address_group", "Block address group", default="VEXORA-BLOCK"),
            FieldSpec("vdom", "VDOM", default="root", advanced=True),
            PROTECTED,
            *TLS_FIELDS,
        ],
        factory=lambda cfg, cr, kw: ad.FortiGate(
            **_ep(cfg),
            api_token=cr.api_token,
            address_group=cfg.address_group,
            vdom=cfg.vdom,
            min_severity=cfg.ingest_min_severity,
            log_device=cfg.log_device,
            **kw,
        ),
        setup=[
            "Create the address group (keep one placeholder member) and deny policies using it.",
            "System → Administrators → REST API admin with read/write on Firewall Address; "
            "restrict trusted hosts to the VEXORA host.",
        ],
    ),
    _spec(
        ingest=_ingest("high", modes=("off", "syslog")),
        vendor="huawei",
        capabilities=ad.HuaweiUSG.CAPABILITIES,
        product="usg",
        method="SSH",
        method_note="Instant blocking with the firewall blacklist over SSH (host key pinned), "
        "plus optional alert import by syslog. Needs an SSH administrator account and SSH access "
        "from VEXORA to the firewall.",
        label="Huawei USG / HiSecEngine",
        kind="network",
        category=NET,
        endpoint=False,
        description="Block / unblock IPs with the firewall blacklist over SSH (host key pinned).",
        config_model=HuaweiConfig,
        credentials_model=UserPassword,
        fields=[
            FieldSpec("host", "Firewall address", placeholder="192.168.1.1"),
            FieldSpec("port", "SSH port", "number", default=22, advanced=True),
            FieldSpec("username", "Username", target="credentials"),
            FieldSpec("password", "Password", "password", target="credentials"),
            FieldSpec(
                "block_command",
                "Block command",
                advanced=True,
                default="firewall blacklist item source-ip {ip} {timeout}",
                help="Run in system-view. {ip} and {timeout} ('timeout N' minutes) are "
                "filled in; adjust to your firmware's syntax if needed.",
            ),
            FieldSpec(
                "unblock_command",
                "Unblock command",
                advanced=True,
                default="undo firewall blacklist item source-ip {ip}",
            ),
            PROTECTED,
        ],
        factory=lambda cfg, cr, kw: ad.HuaweiUSG(
            host=cfg.host,
            port=cfg.port,
            username=cr.username,
            password=cr.password,
            host_key=(cfg.trusted_certificate or {}).get("host_key"),
            block_command=cfg.block_command,
            unblock_command=cfg.unblock_command,
            runner=kw.get("runner"),
        ),
        setup=[
            "Enable the blacklist ('firewall blacklist enable') and SSH (stelnet) for a "
            "dedicated administrator.",
            "Verify the block command against your firmware's command reference.",
            "Optional alert import by syslog: info-center loghost <VEXORA address> (UDP 514) "
            "with the IPS and AV module logs enabled; set 'Import alerts' to Syslog.",
        ],
    ),
    _spec(
        ingest=_ingest("high", modes=("off", "syslog"), default_mode="syslog"),
        vendor="syslog",
        product="cef-leef",
        capabilities=("network.block_ip", "network.unblock_ip"),
        method="Syslog (CEF / LEEF) + blocklist feed",
        method_note=FEED_NOTE,
        label="Other firewall / network security (syslog CEF / LEEF)",
        kind="network",
        category=NET,
        endpoint=False,
        description="Import threat events from any device that sends syslog in CEF or LEEF: "
        "Check Point, Sophos, Cisco FTD, SonicWall, Juniper SRX, WatchGuard, F5, Imperva, "
        "Forcepoint, …; optional IP blocking through a blocklist feed the device pulls.",
        config_model=SyslogDeviceConfig,
        credentials_model=NoCredentials,
        fields=[_mode("none"), PROTECTED],
        factory=_feed_adapter("syslog", "Firewall"),
        setup=[
            "On the device, forward security / threat logs in CEF or LEEF format to the VEXORA "
            "syslog receiver (UDP or TCP 514, or TLS 6514).",
            "Enter the device addresses under Syslog senders; other senders are dropped.",
            "Start the receiver once per installation: docker compose --profile syslog up -d "
            "syslog.",
            *FEED_SETUP,
            "Check Point: a Network Feed object with the feed URL and credentials, used in a "
            "drop rule. Cisco FMC: a Security Intelligence network feed. Others: the vendor's "
            "external / third-party IP feed.",
        ],
    ),
    _spec(
        ingest=_ingest("high", modes=("off", "syslog"), default_mode="syslog"),
        vendor="fortinet",
        product="fortigate-syslog",
        capabilities=("network.block_ip", "network.unblock_ip"),
        method="Syslog + blocklist feed",
        method_note=FEED_NOTE,
        label="Fortinet FortiGate (syslog + blocklist feed)",
        kind="network",
        category=NET,
        endpoint=False,
        description="Threat logs by syslog; IP blocking through an External Block List "
        "(threat feed) the FortiGate pulls. No API token needed.",
        config_model=FortiGateSyslogConfig,
        credentials_model=NoCredentials,
        fields=[_mode("feed"), PROTECTED],
        factory=_feed_adapter("fortinet", "FortiGate"),
        setup=[
            "config log syslogd setting: set status enable, set server <VEXORA address>, "
            "set format default; send UTM (IPS / antivirus) logs.",
            "Enter the FortiGate addresses under Syslog senders.",
            *FEED_SETUP,
            "FortiGate: Security Fabric → External Connectors → Threat Feeds → IP Address, URI = "
            "feed URL, HTTP basic authentication, refresh 5 minutes; use it as the destination "
            "and source of deny policies.",
        ],
    ),
    _spec(
        ingest=_ingest(
            "high",
            [
                FieldSpec(
                    "log_timezone",
                    "Firewall time zone",
                    default="UTC",
                    advanced=True,
                    help="IANA zone of the firewall clock, e.g. Asia/Jakarta "
                    "(threat log times are local).",
                )
            ],
            modes=("off", "syslog"),
            default_mode="syslog",
        ),
        vendor="paloalto",
        product="pan-os-syslog",
        capabilities=("network.block_ip", "network.unblock_ip"),
        method="Syslog + blocklist feed",
        method_note=FEED_NOTE,
        label="Palo Alto Networks PAN-OS (syslog + External Dynamic List)",
        kind="network",
        category=NET,
        endpoint=False,
        description="Threat logs by syslog; IP blocking through an External Dynamic List the "
        "firewall (or Panorama) pulls. No API key needed.",
        config_model=PaloAltoSyslogConfig,
        credentials_model=NoCredentials,
        fields=[_mode("feed"), PROTECTED],
        factory=_feed_adapter("paloalto", "PAN-OS"),
        setup=[
            "Device → Server Profiles → Syslog (VEXORA address, UDP/TCP 514), and a log "
            "forwarding profile sending Threat logs on the security rules.",
            "Enter the firewall addresses under Syslog senders.",
            *FEED_SETUP,
            "PAN-OS: Objects → External Dynamic Lists → type IP List, source = feed URL, client "
            "authentication with the username and password, repeat every 5 minutes; use the "
            "list in deny rules (source and destination).",
        ],
    ),
    _spec(
        ingest=_ingest("high", modes=("off", "syslog"), default_mode="syslog"),
        vendor="huawei",
        product="usg-syslog",
        capabilities=("network.block_ip", "network.unblock_ip"),
        method="Syslog only",
        method_note="Alerts by syslog, without SSH access from VEXORA. IP blocking needs the SSH "
        "connection; the blocklist feed is only useful if your firmware can import an external "
        "IP list (check your firmware documentation).",
        label="Huawei USG / HiSecEngine (syslog)",
        kind="network",
        category=NET,
        endpoint=False,
        description="IPS and antivirus logs by syslog; no SSH account needed.",
        config_model=HuaweiSyslogConfig,
        credentials_model=NoCredentials,
        fields=[_mode("none"), PROTECTED],
        factory=_feed_adapter("huawei", "Huawei USG"),
        setup=[
            "info-center loghost <VEXORA address> with the IPS and AV module logs enabled.",
            "Enter the firewall addresses under Syslog senders.",
        ],
    ),
]
PROTECTED_USERS = FieldSpec(
    "protected_users",
    "Protected accounts",
    required=False,
    placeholder="breakglass@example.com, admin-*@example.com",
    help="Never disabled or signed out by VEXORA (break-glass and admin accounts). "
    "Wildcards allowed, separated by commas.",
)
SPECS += [
    _spec(
        vendor="microsoft",
        capabilities=ad.EntraID.CAPABILITIES,
        product="entra-id",
        label="Microsoft Entra ID",
        kind="identity",
        category=IAM,
        endpoint=False,
        description="Disable / re-enable accounts and revoke sign-in sessions through Microsoft "
        "Graph.",
        config_model=EntraConfig,
        credentials_model=ClientCreds,
        fields=[
            FieldSpec("tenant_id", "Tenant ID or domain", placeholder="contoso.onmicrosoft.com"),
            FieldSpec("client_id", "Application (client) ID", target="credentials"),
            FieldSpec("client_secret", "Client secret", "password", target="credentials"),
            PROTECTED_USERS,
        ],
        factory=lambda cfg, cr, kw: ad.EntraID(
            tenant_id=cfg.tenant_id,
            client_id=cr.client_id,
            client_secret=cr.client_secret,
            protected_users=cfg.protected_users,
            **kw,
        ),
        setup=[
            "Entra admin center → App registrations → New registration (single tenant).",
            "API permissions (Application): User.Read.All, User.EnableDisableAccount.All, "
            "User.RevokeSessions.All → Grant admin consent.",
            "Certificates & secrets → New client secret; enter tenant, client ID and secret here.",
            "List your break-glass and admin accounts under Protected accounts.",
        ],
    ),
    _spec(
        vendor="okta",
        capabilities=ad.Okta.CAPABILITIES,
        product="workforce-identity",
        label="Okta",
        kind="identity",
        category=IAM,
        endpoint=False,
        description="Suspend / unsuspend users and clear their sessions through the Okta API.",
        config_model=OktaConfig,
        credentials_model=ApiTokenCreds,
        fields=[
            FieldSpec("url", "Okta org URL", "url", placeholder="https://example.okta.com"),
            FieldSpec("api_token", "API token", "password", target="credentials"),
            PROTECTED_USERS,
        ],
        factory=lambda cfg, cr, kw: ad.Okta(
            url=cfg.url, api_token=cr.api_token, protected_users=cfg.protected_users, **kw
        ),
        setup=[
            "Create a dedicated service admin with a custom admin role limited to user "
            "lifecycle and session management for the groups VEXORA may act on.",
            "Security → API → Tokens → Create token (as that admin); enter it here.",
            "List your super admins and break-glass accounts under Protected accounts.",
        ],
    ),
]
from vexora.automation.forensics.velociraptor import Velociraptor  # noqa: E402

SPECS += [
    _spec(
        vendor="velociraptor",
        capabilities=Velociraptor.CAPABILITIES,
        product="server",
        label="Velociraptor",
        kind="forensics",
        category=DFIR,
        endpoint=False,
        description="Forensic triage collection, YARA process scans and read-only artifact "
        "collection on endpoints, through the Velociraptor server API (no live shell).",
        config_model=VelociraptorConfig,
        credentials_model=VelociraptorCreds,
        fields=[
            FieldSpec(
                "api_config",
                "API client config (api.config.yaml)",
                "textarea",
                target="credentials",
                help="Output of: velociraptor --config server.config.yaml config api_client "
                "--name vexora --role investigator api.config.yaml",
            ),
            FieldSpec(
                "org_id",
                "Organisation ID",
                required=False,
                advanced=True,
                help="Only for multi-tenant servers; empty = root org",
            ),
        ],
        factory=lambda cfg, cr, kw: Velociraptor(api_config=cr.api_config, org_id=cfg.org_id),
        setup=[
            "On the Velociraptor server, create an API client with the 'investigator' role "
            "(it can collect artifacts and read results, not change server settings).",
            "Make sure the API port (gui/api, default 8001) is reachable from the VEXORA host "
            "and api_connection_string in the file points to it.",
            "Paste the whole api.config.yaml here; it is stored encrypted.",
        ],
    ),
]
register(SPECS)
_ = ClassVar
