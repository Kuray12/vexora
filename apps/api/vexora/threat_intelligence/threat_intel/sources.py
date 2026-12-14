"""Threat intelligence source catalogue: form fields, config and credential models."""

from __future__ import annotations

from typing import ClassVar

from pydantic import BaseModel, ConfigDict, Field

from vexora.integrations.connectors.vendors import (
    TLS_FIELDS,
    EndpointConfig,
    FieldSpec,
    SyncOptions,
    VendorSpec,
    register,
)
from vexora.threat_intelligence.threat_intel import adapters as ad


def _lookback(default: int = 168) -> int:
    return Field(default=default, ge=1, le=720)  # type: ignore[return-value]


class MISPConfig(EndpointConfig):
    allow_http: ClassVar[bool] = True
    initial_lookback_hours: int = _lookback()


class OpenCTIConfig(EndpointConfig):
    allow_http: ClassVar[bool] = True
    initial_lookback_hours: int = _lookback()
    # Threat actors, campaigns, malware, ATT&CK techniques, targets and indicator attribution.
    import_actors: bool = True


class ThreatFoxConfig(SyncOptions):
    initial_lookback_hours: int = Field(default=72, ge=1, le=168)  # API serves at most 7 days


class URLhausConfig(SyncOptions):
    initial_lookback_hours: int = _lookback()


class OTXConfig(SyncOptions):
    initial_lookback_hours: int = _lookback()


class AbuseIPDBConfig(SyncOptions):
    import_blacklist: bool = True
    blacklist_min_confidence: int = Field(default=90, ge=25, le=100)
    # Opt-in: sends public IPs seen in your alerts to AbuseIPDB for a reputation check.
    check_observed_ips: bool = False
    max_checks_per_sync: int = Field(default=50, ge=1, le=500)
    indicator_threshold: int = Field(default=75, ge=1, le=100)


class VirusTotalConfig(SyncOptions):
    # What is looked up. Each lookup sends the value to VirusTotal. URLs are off by default
    # because they can carry tokens or personal data in their path or query.
    check_ips: bool = True
    check_domains: bool = True
    check_hashes: bool = True
    check_urls: bool = False
    # Public API: 4 lookups/minute and 500/day. Raise both for a premium key.
    lookups_per_sync: int = Field(default=4, ge=1, le=500)
    daily_quota: int = Field(default=500, ge=1, le=1_000_000)
    recheck_hours: int = Field(default=24, ge=1, le=720)
    malicious_threshold: int = Field(default=3, ge=1, le=100)


class NvdConfig(SyncOptions):
    pass


class KevConfig(SyncOptions):
    pass


class EpssConfig(SyncOptions):
    pass


class _Creds(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ApiKey(_Creds):
    api_key: str = Field(min_length=8, max_length=500)


class ApiToken(_Creds):
    api_token: str = Field(min_length=8, max_length=500)


class AuthKey(_Creds):
    auth_key: str = Field(min_length=8, max_length=500)


class NoCredentials(_Creds):
    pass


class OptionalApiKey(_Creds):
    api_key: str | None = Field(default=None, max_length=500)


def _sync_fields(interval: int, lookback: int | None = 168) -> list[FieldSpec]:
    out = [
        FieldSpec(
            "sync_interval_seconds",
            "Sync interval (seconds)",
            "number",
            target="connector",
            required=False,
            advanced=True,
            default=interval,
        )
    ]
    if lookback:
        out.insert(
            0,
            FieldSpec(
                "initial_lookback_hours",
                "First import window (hours)",
                "number",
                required=False,
                advanced=True,
                default=lookback,
            ),
        )
    return out


def _switch(key: str, label: str, *, default: bool, help_: str | None = None) -> FieldSpec:
    """Advanced on/off option rendered as a select (current value first)."""
    on, off = ("true", "false") if default else ("false", "true")
    return FieldSpec(
        key,
        label,
        "select",
        required=False,
        advanced=True,
        default=on,
        options=[on, off],
        option_labels={"true": "Yes", "false": "No"},
        help=help_,
    )


def _sync(*a, **kw):  # type: ignore[no-untyped-def]
    from vexora.threat_intelligence.threat_intel.service import sync

    return sync(*a, **kw)


def _ep(cfg: EndpointConfig) -> dict:  # type: ignore[type-arg]
    return {
        "url": cfg.url,
        "ca_pem": cfg.ca_pem,
        "server_name": cfg.server_name,
        "pinned_sha256": cfg.pinned_sha256,
        "internal_networks": cfg.internal_networks if cfg.plain_http else None,
    }


IND = "Indicator sources"
NETS = FieldSpec(
    "internal_networks",
    "Internal networks (CIDR, http:// only)",
    required=False,
    advanced=True,
    placeholder="172.32.0.0/16",
    help="Only if your LAN uses addresses outside the private ranges (10/8, 172.16/12, "
    "192.168/16): declare them here so plain http:// is allowed to them. Comma separated.",
)
HTTP_HELP = (
    "https:// or http://. Plain http:// is accepted only for a host on your local network "
    "(private address) because the token is then sent unencrypted."
)
VULN = "Vulnerability intelligence (public)"

TI_VENDORS = [
    VendorSpec(
        vendor="misp",
        product="misp",
        label="MISP",
        description="IDS-flagged attributes (IPs, domains, URLs, hashes, e-mail) from your MISP.",
        config_model=MISPConfig,
        credentials_model=ApiKey,
        fields=[
            FieldSpec("url", "MISP URL", "url", placeholder="https://misp.example", help=HTTP_HELP),
            FieldSpec(
                "api_key",
                "Auth key",
                "password",
                target="credentials",
                help="MISP → Global actions → My profile → Auth keys. Use a read-only user.",
            ),
            NETS,
            *TLS_FIELDS,
        ],
        factory=lambda cfg, cr, kw: ad.MISPSource(**_ep(cfg), api_key=cr.api_key, **kw),
        kind="threat_intel",
        category=IND,
        sync=_sync,
        sync_fields=_sync_fields(3600),
        setup=[
            "Create a read-only MISP user and an auth key for VEXORA.",
            "Only attributes flagged 'to_ids' are imported.",
        ],
    ),
    VendorSpec(
        vendor="opencti",
        product="opencti",
        label="OpenCTI",
        description="STIX indicators (single-observable patterns), plus threat actors, campaigns, "
        "malware, ATT&CK techniques, targets and indicator attribution from your OpenCTI platform.",
        config_model=OpenCTIConfig,
        credentials_model=ApiToken,
        fields=[
            FieldSpec(
                "url",
                "OpenCTI URL",
                "url",
                placeholder="http://192.168.1.10:8080 or https://opencti.example",
                help=HTTP_HELP,
            ),
            FieldSpec(
                "api_token",
                "API token",
                "password",
                target="credentials",
                help="Profile → API access. Use a dedicated account with read access.",
            ),
            FieldSpec(
                "import_actors",
                "Import threat actors and ATT&CK context",
                "select",
                required=False,
                advanced=True,
                default="true",
                options=["true", "false"],
            ),
            NETS,
            *TLS_FIELDS,
        ],
        factory=lambda cfg, cr, kw: ad.OpenCTISource(**_ep(cfg), api_token=cr.api_token, **kw),
        kind="threat_intel",
        category=IND,
        sync=_sync,
        sync_fields=_sync_fields(3600),
        setup=["Create a dedicated OpenCTI user with read access and copy its API token."],
    ),
    VendorSpec(
        vendor="abusech",
        product="threatfox",
        label="abuse.ch ThreatFox",
        description="Malware IOCs (C2 IPs, domains, URLs, hashes) shared by the community.",
        config_model=ThreatFoxConfig,
        credentials_model=AuthKey,
        fields=[
            FieldSpec(
                "auth_key",
                "Auth-Key",
                "password",
                target="credentials",
                help="Free key from auth.abuse.ch.",
            )
        ],
        factory=lambda cfg, cr, kw: ad.ThreatFoxSource(auth_key=cr.auth_key, **kw),
        endpoint=False,
        cursor_keys=(),
        kind="threat_intel",
        category=IND,
        sync=_sync,
        sync_fields=_sync_fields(3600, 72),
        setup=[
            "Get a free Auth-Key at auth.abuse.ch.",
            "Allow outbound HTTPS to threatfox-api.abuse.ch.",
        ],
    ),
    VendorSpec(
        vendor="abusech",
        product="urlhaus",
        label="abuse.ch URLhaus",
        description="URLs recently used for malware distribution.",
        config_model=URLhausConfig,
        credentials_model=AuthKey,
        fields=[
            FieldSpec(
                "auth_key",
                "Auth-Key",
                "password",
                target="credentials",
                help="Free key from auth.abuse.ch.",
            )
        ],
        factory=lambda cfg, cr, kw: ad.URLhausSource(auth_key=cr.auth_key, **kw),
        endpoint=False,
        cursor_keys=(),
        kind="threat_intel",
        category=IND,
        sync=_sync,
        sync_fields=_sync_fields(3600),
        setup=[
            "Get a free Auth-Key at auth.abuse.ch.",
            "Allow outbound HTTPS to urlhaus-api.abuse.ch.",
        ],
    ),
    VendorSpec(
        vendor="alienvault",
        product="otx",
        label="AlienVault OTX",
        description="Indicators from the OTX pulses your account subscribes to.",
        config_model=OTXConfig,
        credentials_model=ApiKey,
        fields=[
            FieldSpec(
                "api_key",
                "OTX API key",
                "password",
                target="credentials",
                help="otx.alienvault.com → Settings → API key.",
            )
        ],
        factory=lambda cfg, cr, kw: ad.OTXSource(api_key=cr.api_key, **kw),
        endpoint=False,
        cursor_keys=(),
        kind="threat_intel",
        category=IND,
        sync=_sync,
        sync_fields=_sync_fields(3600),
        setup=[
            "Subscribe to the pulses you trust in OTX; only those are imported.",
            "Allow outbound HTTPS to otx.alienvault.com.",
        ],
    ),
    VendorSpec(
        vendor="abuseipdb",
        product="abuseipdb",
        label="AbuseIPDB",
        description="IP reputation: daily blacklist of reported IPs; optional checks of public IPs "
        "seen in your alerts.",
        config_model=AbuseIPDBConfig,
        credentials_model=ApiKey,
        fields=[
            FieldSpec(
                "api_key",
                "API key",
                "password",
                target="credentials",
                help="abuseipdb.com → Account → API. Free plan: 1,000 checks and 5 blacklist "
                "downloads per day.",
            ),
            FieldSpec(
                "blacklist_min_confidence",
                "Blacklist minimum confidence (%)",
                "number",
                required=False,
                advanced=True,
                default=90,
            ),
            FieldSpec(
                "check_observed_ips",
                "Check public IPs seen in alerts",
                "select",
                required=False,
                advanced=True,
                default="false",
                options=["false", "true"],
                help="Opt-in. Sends those IPs to AbuseIPDB (outbound data).",
            ),
            FieldSpec(
                "max_checks_per_sync",
                "Max IP checks per sync",
                "number",
                required=False,
                advanced=True,
                default=50,
            ),
            FieldSpec(
                "indicator_threshold",
                "Treat as indicator from score (%)",
                "number",
                required=False,
                advanced=True,
                default=75,
            ),
        ],
        factory=lambda cfg, cr, kw: ad.AbuseIPDBSource(api_key=cr.api_key, **kw),
        endpoint=False,
        cursor_keys=(),
        kind="threat_intel",
        category=IND,
        sync=_sync,
        sync_fields=_sync_fields(21600, None),
        setup=[
            "Create a free API key at abuseipdb.com.",
            "Allow outbound HTTPS to api.abuseipdb.com.",
            "The blacklist is downloaded at most once per 20 h (free-plan limit).",
        ],
    ),
    VendorSpec(
        vendor="virustotal",
        product="virustotal",
        label="VirusTotal",
        description="Reputation of IPs, domains, file hashes and (optionally) URLs seen in your "
        "alerts: engine detections, community score and threat label.",
        config_model=VirusTotalConfig,
        credentials_model=ApiKey,
        fields=[
            FieldSpec(
                "api_key",
                "API key",
                "password",
                target="credentials",
                help="virustotal.com → your profile → API key. Public API: 4 lookups per "
                "minute and 500 per day; not licensed for commercial use.",
            ),
            _switch("check_ips", "Look up public IPs", default=True),
            _switch("check_domains", "Look up domains", default=True),
            _switch("check_hashes", "Look up file hashes", default=True),
            _switch(
                "check_urls",
                "Look up URLs",
                default=False,
                help_="URLs can contain tokens or personal data; they are sent as-is.",
            ),
            FieldSpec(
                "lookups_per_sync",
                "Lookups per sync",
                "number",
                required=False,
                advanced=True,
                default=4,
                help="Public API: at most 4 per minute. Keep the sync interval at 60 s or more.",
            ),
            FieldSpec(
                "daily_quota",
                "Daily lookup quota",
                "number",
                required=False,
                advanced=True,
                default=500,
            ),
            FieldSpec(
                "recheck_hours",
                "Re-check a value after (hours)",
                "number",
                required=False,
                advanced=True,
                default=24,
            ),
            FieldSpec(
                "malicious_threshold",
                "Treat as indicator from (engines flagging malicious)",
                "number",
                required=False,
                advanced=True,
                default=3,
            ),
        ],
        factory=lambda cfg, cr, kw: ad.VirusTotalSource(api_key=cr.api_key, **kw),
        endpoint=False,
        cursor_keys=(),
        kind="threat_intel",
        category=IND,
        sync=_sync,
        sync_fields=_sync_fields(300, None),
        setup=[
            "Copy the API key from your VirusTotal profile.",
            "Allow outbound HTTPS to www.virustotal.com.",
            "Only values seen in alerts during the last 7 days are looked up, newest first. "
            "Private IPs are never sent.",
            "A value flagged by enough engines becomes an indicator for 7 days.",
        ],
    ),
    VendorSpec(
        vendor="nist",
        product="nvd",
        label="NVD (NIST)",
        description="National Vulnerability Database: CVSS vector, CWE, description and references "
        "for CVEs on your assets.",
        config_model=NvdConfig,
        credentials_model=OptionalApiKey,
        fields=[
            FieldSpec(
                "api_key",
                "API key",
                "password",
                target="credentials",
                required=False,
                help="Optional but recommended (nvd.nist.gov/developers): about 10x faster.",
            )
        ],
        factory=lambda cfg, cr, kw: ad.NvdSource(api_key=cr.api_key, **kw),
        endpoint=False,
        cursor_keys=(),
        kind="threat_intel",
        category=VULN,
        sync=_sync,
        sync_fields=_sync_fields(3600, None),
        setup=[
            "Allow outbound HTTPS to services.nvd.nist.gov.",
            "Only CVE ids are requested. Existing CVEs are filled in gradually (NVD rate limits).",
        ],
    ),
    VendorSpec(
        vendor="cisa",
        product="kev",
        label="CISA KEV",
        description="CISA Known Exploited Vulnerabilities catalogue (public, no account).",
        config_model=KevConfig,
        credentials_model=NoCredentials,
        fields=[],
        factory=lambda cfg, cr, kw: ad.CisaKevSource(**kw),
        endpoint=False,
        cursor_keys=(),
        kind="threat_intel",
        category=VULN,
        sync=_sync,
        sync_fields=_sync_fields(86400, None),
        setup=[
            "Allow outbound HTTPS to www.cisa.gov. Nothing is sent; the catalogue is downloaded."
        ],
    ),
    VendorSpec(
        vendor="first",
        product="epss",
        label="FIRST EPSS",
        description="Exploit Prediction Scoring System: chance of exploitation per CVE (public).",
        config_model=EpssConfig,
        credentials_model=NoCredentials,
        fields=[],
        factory=lambda cfg, cr, kw: ad.EpssSource(**kw),
        endpoint=False,
        cursor_keys=(),
        kind="threat_intel",
        category=VULN,
        sync=_sync,
        sync_fields=_sync_fields(86400, None),
        setup=[
            "Allow outbound HTTPS to api.first.org.",
            "Only CVE ids known to VEXORA are sent, never host or asset data.",
        ],
    ),
]
register(TI_VENDORS)
