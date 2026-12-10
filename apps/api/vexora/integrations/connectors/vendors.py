"""SIEM vendor registry: per-vendor config/credential models, form fields and adapters.

The UI renders the "Connect" form from ``FieldSpec`` entries, so adding a
vendor means one ``VendorSpec`` here plus its adapter module.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from typing import Any, ClassVar, Literal, Self
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from vexora.integrations.connectors import tls
from vexora.integrations.connectors.elastic import DEFAULT_INDEX as ELASTIC_INDEX
from vexora.integrations.connectors.elastic import ElasticSecurityConnector
from vexora.integrations.connectors.graylog import GraylogConnector
from vexora.integrations.connectors.qradar import QRadarConnector
from vexora.integrations.connectors.sentinel import SentinelConnector
from vexora.integrations.connectors.splunk import SplunkConnector
from vexora.integrations.connectors.wazuh import DEFAULT_INDEX as WAZUH_INDEX
from vexora.integrations.connectors.wazuh import WazuhIndexerConnector

GUID = r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
MinSeverity = Literal["critical", "high", "medium", "low", "informational", "none"]


# --------------------------------------------------------------------------- #
# Config models
# --------------------------------------------------------------------------- #


class SyncOptions(BaseModel):
    model_config = ConfigDict(extra="forbid")
    initial_lookback_hours: int = Field(default=24, ge=1, le=720)
    orchestrate_min_severity: MinSeverity = "medium"
    max_runs_per_sync: int = Field(default=100, ge=0, le=1000)


def parse_internal_networks(v: str | None) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """Comma/space separated CIDRs. Broad ranges are refused (IPv4 /8, IPv6 /32 at most)."""
    out = []
    for part in (v or "").replace(",", " ").split():
        try:
            net = ipaddress.ip_network(part, strict=False)
        except ValueError as exc:
            raise ValueError(f"'{part}' is not a valid network (example: 172.32.0.0/16)") from exc
        if net.prefixlen < (8 if net.version == 4 else 32):
            raise ValueError(f"'{part}' is too broad to declare as an internal network")
        out.append(net)
    if len(out) > 20:
        raise ValueError("at most 20 internal networks")
    return out


class EndpointConfig(SyncOptions):
    """On-prem HTTPS endpoint: CA, or trust-on-first-use certificate pin.

    Subclasses may set ``allow_http`` for on-prem tools commonly run without TLS
    on a local network; plain HTTP is then refused at connect time unless the host
    resolves only to private, loopback or link-local addresses.
    """

    allow_http: ClassVar[bool] = False
    # Address ranges the administrator declares internal (non-RFC 1918 LANs), for http:// only.
    internal_networks: str | None = Field(default=None, max_length=500)

    url: str = Field(min_length=8, max_length=300)
    ca_pem: str | None = Field(default=None, max_length=20000)
    server_name: str | None = Field(default=None, max_length=255)
    pinned_sha256: str | None = None
    trusted_certificate: dict[str, Any] | None = None  # set by trust-on-first-use

    @field_validator("url")
    @classmethod
    def _https(cls, v: str) -> str:
        v = v.strip().rstrip("/")
        if v.startswith("http://") and cls.allow_http:
            host = urlsplit(v).hostname
            if not host:
                raise ValueError("the URL has no host")
            return v
        if not v.startswith("https://"):
            raise ValueError(
                "the URL must use http:// or https://"
                if cls.allow_http
                else "the URL must use https://"
            )
        tls._host_port(v)
        return v

    @field_validator("internal_networks")
    @classmethod
    def _networks(cls, v: str | None) -> str | None:
        return ", ".join(str(n) for n in parse_internal_networks(v)) or None

    @property
    def plain_http(self) -> bool:
        return self.url.startswith("http://")

    @model_validator(mode="after")
    def _http_has_no_tls_options(self) -> Self:
        if self.plain_http and (self.ca_pem or self.server_name):
            raise ValueError("CA certificate and TLS server name only apply to https:// URLs")
        if self.plain_http:
            self.pinned_sha256, self.trusted_certificate = None, None
        return self

    @field_validator("ca_pem")
    @classmethod
    def _ca(cls, v: str | None) -> str | None:
        if v and v.strip():
            tls.validate_ca_pem(v.strip())
            return v.strip()
        return None

    @field_validator("server_name")
    @classmethod
    def _sn(cls, v: str | None) -> str | None:
        return v.strip() if v and v.strip() else None

    @field_validator("pinned_sha256")
    @classmethod
    def _pin(cls, v: str | None) -> str | None:
        return tls.normalize_fingerprint(v)


class WazuhConfig(EndpointConfig):
    index_pattern: str = Field(
        default=WAZUH_INDEX, min_length=1, max_length=200, pattern=r"^[a-z0-9.*_\-,]+$"
    )
    time_field: str = Field(default="timestamp", pattern=r"^[A-Za-z0-9_.@]+$", max_length=64)
    # only alerts with rule.level >= this are imported (filtered in the indexer query)
    min_rule_level: int = Field(default=5, ge=0, le=15)
    # Wazuh 4.8+ vulnerability detector state (read every 6 h after a successful sync).
    import_vulnerabilities: bool = True
    vulnerability_index: str = Field(
        default="wazuh-states-vulnerabilities-*", max_length=200, pattern=r"^[a-z0-9.*_\-,]+$"
    )


class ElasticConfig(EndpointConfig):
    index_pattern: str = Field(
        default=ELASTIC_INDEX, min_length=1, max_length=200, pattern=r"^[a-z0-9.*_\-,:]+$"
    )
    # Event indices that detection rules (Sigma) search; alerts come from index_pattern.
    detection_index: str = Field(
        default="logs-*,winlogbeat-*,auditbeat-*,filebeat-*",
        min_length=1,
        max_length=300,
        pattern=r"^[a-z0-9.*_\-,:]+$",
    )
    time_field: str = Field(default="@timestamp", pattern=r"^[A-Za-z0-9_.@]+$", max_length=64)
    # only alerts with kibana.alert.severity at or above this are imported
    min_severity: Literal["low", "medium", "high", "critical"] = "low"


class SplunkConfig(EndpointConfig):
    index: str = Field(
        default="notable", min_length=1, max_length=100, pattern=r"^[A-Za-z0-9_*:\-]+$"
    )
    # Indexes that detection rules (Sigma) search, comma separated.
    detection_index: str = Field(
        default="*", min_length=1, max_length=300, pattern=r"^[A-Za-z0-9_*:\-,]+$"
    )
    # only notables with urgency at or above this are imported
    min_urgency: Literal["informational", "low", "medium", "high", "critical"] = "low"


class GraylogConfig(EndpointConfig):
    # only events with priority >= this are imported (1 low, 2 normal, 3 high, 4 critical)
    min_priority: int = Field(default=1, ge=1, le=4)


class GraylogToken(BaseModel):
    model_config = ConfigDict(extra="forbid")
    token: str = Field(min_length=8, max_length=500)


class QRadarConfig(EndpointConfig):
    api_version: str | None = Field(default=None, pattern=r"^\d{1,2}(\.\d{1,2})?$")
    # only offenses with magnitude >= this are imported (2 = VEXORA "low" and above)
    min_magnitude: int = Field(default=2, ge=1, le=10)

    @field_validator("api_version", mode="before")
    @classmethod
    def _blank(cls, v: Any) -> Any:
        return None if v in ("", None) else v


class SentinelConfig(SyncOptions):
    tenant_id: str = Field(pattern=GUID)
    client_id: str = Field(pattern=GUID)
    workspace_id: str = Field(pattern=GUID)
    # only SecurityAlert rows with AlertSeverity at or above this are imported
    min_severity: Literal["Informational", "Low", "Medium", "High"] = "Low"


# --------------------------------------------------------------------------- #
# Credential models (stored encrypted, never returned)
# --------------------------------------------------------------------------- #


class UserPassword(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(min_length=1, max_length=200)
    password: str = Field(min_length=1, max_length=500)


class ElasticCredentials(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str | None = Field(default=None, max_length=200)
    password: str | None = Field(default=None, max_length=500)
    api_key: str | None = Field(default=None, max_length=500)

    @model_validator(mode="after")
    def _one(self) -> ElasticCredentials:
        self.username = self.username or None
        self.password = self.password or None
        self.api_key = self.api_key or None
        if not self.api_key and not (self.username and self.password):
            raise ValueError("enter a username and password, or an API key")
        return self


class TokenCredentials(BaseModel):
    model_config = ConfigDict(extra="forbid")
    token: str = Field(min_length=8, max_length=500)


class ClientSecret(BaseModel):
    model_config = ConfigDict(extra="forbid")
    client_secret: str = Field(min_length=8, max_length=500)


# --------------------------------------------------------------------------- #
# Registry
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class FieldSpec:
    key: str
    label: str
    type: Literal["url", "text", "password", "textarea", "number", "select"] = "text"
    target: Literal["config", "credentials", "connector"] = "config"
    required: bool = True
    advanced: bool = False
    placeholder: str | None = None
    help: str | None = None
    default: Any = None
    options: list[str] | None = None
    option_labels: dict[str, str] | None = None  # shown instead of the raw option value


def _url(placeholder: str, help_: str) -> FieldSpec:
    return FieldSpec("url", "URL", "url", placeholder=placeholder, help=help_)


USER = FieldSpec(
    "username", "Username", target="credentials", help="Use a dedicated read-only account."
)
PASS = FieldSpec("password", "Password", "password", target="credentials")
TLS_FIELDS = [
    FieldSpec(
        "ca_pem",
        "CA certificate (PEM)",
        "textarea",
        required=False,
        advanced=True,
        help="Optional. Without a CA, VEXORA pins the server certificate on first use.",
    ),
    FieldSpec(
        "server_name",
        "Expected certificate name",
        required=False,
        advanced=True,
        help="Only with a CA, when the certificate name differs from the URL host.",
    ),
]
SYNC_FIELDS = [
    FieldSpec(
        "initial_lookback_hours",
        "Initial lookback (hours)",
        "number",
        required=False,
        advanced=True,
        default=24,
    ),
    FieldSpec(
        "sync_interval_seconds",
        "Sync interval (seconds)",
        "number",
        target="connector",
        required=False,
        advanced=True,
        default=60,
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


@dataclass(frozen=True)
class VendorSpec:
    vendor: str
    product: str
    label: str
    description: str
    config_model: type[SyncOptions]
    credentials_model: type[BaseModel]
    fields: list[FieldSpec]
    factory: Callable[[Any, Any, dict[str, Any]], Any] = field(repr=False)
    endpoint: bool = True  # on-prem HTTPS endpoint → certificate pinning applies
    cursor_keys: tuple[str, ...] = ("url",)
    setup: list[str] = field(default_factory=list)
    validation: str = "Not yet validated against a real instance"
    kind: str = "siem"  # siem | threat_intel
    sync_fields: list[FieldSpec] | None = None  # default: SIEM sync options
    # Non-SIEM connectors provide their own sync: async (db, connector, trigger, adapter) -> job
    sync: Callable[..., Any] | None = field(default=None, repr=False)
    category: str = ""  # grouping in the UI (e.g. "Indicators", "Vulnerability intelligence")
    capabilities: tuple[str, ...] = ()  # response capabilities (EDR / network connectors)
    ingests_alerts: bool = False  # EDR / network connectors that can also import alerts
    # Connection options of one product (e.g. API vs syslog + blocklist feed): shown as choices
    # with a note when connecting.
    method: str = ""
    method_note: str = ""

    def public(self) -> dict[str, Any]:
        return {
            "vendor": self.vendor,
            "product": self.product,
            "label": self.label,
            "description": self.description,
            "endpoint": self.endpoint,
            "kind": self.kind,
            "category": self.category,
            "capabilities": list(self.capabilities),
            "ingests_alerts": self.ingests_alerts,
            "method": self.method,
            "method_note": self.method_note,
            "fields": [
                asdict(f)
                for f in [
                    *self.fields,
                    *(SYNC_FIELDS if self.sync_fields is None else self.sync_fields),
                ]
            ],
            "setup": self.setup,
            "validation": self.validation,
        }


def _endpoint_kw(cfg: EndpointConfig) -> dict[str, Any]:
    return {
        "url": cfg.url,
        "ca_pem": cfg.ca_pem,
        "server_name": cfg.server_name,
        "pinned_sha256": cfg.pinned_sha256,
    }


VENDORS: list[VendorSpec] = [
    VendorSpec(
        vendor="wazuh",
        product="wazuh-indexer",
        label="Wazuh",
        description="Alerts from the Wazuh Indexer (OpenSearch), read-only.",
        config_model=WazuhConfig,
        credentials_model=UserPassword,
        fields=[
            _url(
                "https://wazuh-indexer.example:9200",
                "Wazuh Indexer API (port 9200), not the dashboard.",
            ),
            USER,
            PASS,
            FieldSpec(
                "index_pattern", "Index pattern", required=False, advanced=True, default=WAZUH_INDEX
            ),
            FieldSpec(
                "time_field", "Time field", required=False, advanced=True, default="timestamp"
            ),
            FieldSpec(
                "vulnerability_index",
                "Vulnerability state index",
                required=False,
                advanced=True,
                default="wazuh-states-vulnerabilities-*",
                help="Wazuh 4.8+ vulnerability detector; the account needs read on this index.",
            ),
            *TLS_FIELDS,
        ],
        factory=lambda cfg, cr, kw: WazuhIndexerConnector(
            **_endpoint_kw(cfg),
            username=cr.username,
            password=cr.password,
            index_pattern=cfg.index_pattern,
            time_field=cfg.time_field,
            min_rule_level=cfg.min_rule_level,
            **kw,
        ),
        cursor_keys=("url", "index_pattern", "time_field"),
        setup=[
            "Create a read-only role on wazuh-alerts-* and a dedicated user"
            " (see docs/history/phase-2-report.md).",
            "Allow the VEXORA host to reach port 9200.",
        ],
        validation="Validated end-to-end against a real Wazuh 4.14.6 indexer"
        " (certificate pinning, authentication, read, incremental sync)",
    ),
    VendorSpec(
        vendor="splunk",
        product="splunk-es",
        label="Splunk Enterprise Security",
        description="Notable events from Splunk ES via the management REST API.",
        config_model=SplunkConfig,
        credentials_model=UserPassword,
        fields=[
            _url("https://splunk.example:8089", "Management port (8089), not the web UI port."),
            USER,
            PASS,
            FieldSpec(
                "index",
                "Index",
                required=False,
                advanced=True,
                default="notable",
                help="Splunk ES stores notable events in index=notable.",
            ),
            FieldSpec(
                "detection_index",
                "Detection rule indexes",
                required=False,
                advanced=True,
                default="*",
                help="Indexes that enabled detection rules search (comma separated). Narrow it "
                "to the event indexes you need, e.g. wineventlog,sysmon.",
            ),
            *TLS_FIELDS,
        ],
        factory=lambda cfg, cr, kw: SplunkConnector(
            **_endpoint_kw(cfg),
            username=cr.username,
            password=cr.password,
            index=cfg.index,
            min_urgency=cfg.min_urgency,
            **kw,
        ),
        cursor_keys=("url", "index"),
        setup=[
            "Create a Splunk user with a role that can search index=notable (no admin role).",
            "Allow the VEXORA host to reach port 8089.",
        ],
    ),
    VendorSpec(
        vendor="graylog",
        product="graylog",
        label="Graylog",
        description="Alerts (events with alerting) from Graylog 4+ via the Events API.",
        config_model=GraylogConfig,
        credentials_model=GraylogToken,
        fields=[
            _url("https://graylog.example:9000", "Graylog web/API address."),
            FieldSpec(
                "token",
                "Access token",
                "password",
                target="credentials",
                help="System → Users → (read-only user) → Edit tokens. Stored encrypted.",
            ),
            *TLS_FIELDS,
        ],
        factory=lambda cfg, cr, kw: GraylogConnector(
            **_endpoint_kw(cfg), token=cr.token, min_priority=cfg.min_priority, **kw
        ),
        setup=[
            "Create a Graylog user with the Reader role plus permission to view the event "
            "definitions and streams you want in VEXORA (no admin role).",
            "Create an access token for that user.",
            "Allow the VEXORA host to reach the Graylog API port.",
        ],
    ),
    VendorSpec(
        vendor="qradar",
        product="qradar-siem",
        label="IBM QRadar",
        description="Offenses from IBM QRadar SIEM via the REST API.",
        config_model=QRadarConfig,
        credentials_model=TokenCredentials,
        fields=[
            _url("https://qradar-console.example", "QRadar console address."),
            FieldSpec(
                "token",
                "Authorized service token (SEC)",
                "password",
                target="credentials",
                help="Admin → Authorized Services; use a security profile limited to"
                " the needed domains.",
            ),
            FieldSpec(
                "api_version",
                "API version",
                required=False,
                advanced=True,
                placeholder="e.g. 19.0",
                help="Optional; leave empty to use the console's default.",
            ),
            *TLS_FIELDS,
        ],
        factory=lambda cfg, cr, kw: QRadarConnector(
            **_endpoint_kw(cfg),
            token=cr.token,
            api_version=cfg.api_version,
            min_magnitude=cfg.min_magnitude,
            **kw,
        ),
        setup=[
            "Create an authorized service token with a read-only user role (Offenses).",
            "Allow the VEXORA host to reach the console on port 443.",
        ],
    ),
    VendorSpec(
        vendor="microsoft",
        product="sentinel",
        label="Microsoft Sentinel",
        description="SecurityAlert records from the Sentinel Log Analytics workspace.",
        config_model=SentinelConfig,
        credentials_model=ClientSecret,
        fields=[
            FieldSpec("tenant_id", "Tenant ID", placeholder="00000000-0000-0000-0000-000000000000"),
            FieldSpec(
                "client_id",
                "Client (application) ID",
                placeholder="00000000-0000-0000-0000-000000000000",
            ),
            FieldSpec("client_secret", "Client secret", "password", target="credentials"),
            FieldSpec(
                "workspace_id",
                "Workspace ID",
                placeholder="00000000-0000-0000-0000-000000000000",
                help="Log Analytics workspace ID (Overview page), not the workspace name.",
            ),
        ],
        factory=lambda cfg, cr, kw: SentinelConnector(
            tenant_id=cfg.tenant_id,
            client_id=cfg.client_id,
            client_secret=cr.client_secret,
            workspace_id=cfg.workspace_id,
            min_severity=cfg.min_severity,
            **kw,
        ),
        endpoint=False,
        cursor_keys=("tenant_id", "workspace_id"),
        setup=[
            "Register an app in Microsoft Entra ID and create a client secret.",
            "Assign the app the Log Analytics Reader role on the Sentinel workspace.",
            "Allow outbound HTTPS to login.microsoftonline.com and api.loganalytics.azure.com.",
        ],
    ),
    VendorSpec(
        vendor="elastic",
        product="elastic-security",
        label="Elastic Security",
        description="Detection alerts from Elastic Security (Elasticsearch API).",
        config_model=ElasticConfig,
        credentials_model=ElasticCredentials,
        fields=[
            _url("https://elasticsearch.example:9200", "Elasticsearch endpoint, not Kibana."),
            FieldSpec(
                "username",
                "Username",
                target="credentials",
                required=False,
                help="Use a dedicated read-only user, or an API key below.",
            ),
            FieldSpec("password", "Password", "password", target="credentials", required=False),
            FieldSpec(
                "api_key",
                "API key (instead of username/password)",
                "password",
                target="credentials",
                required=False,
                advanced=True,
                help="Base64 'id:api_key' encoded key.",
            ),
            FieldSpec(
                "index_pattern",
                "Alerts index",
                required=False,
                advanced=True,
                default=ELASTIC_INDEX,
                help="Change 'default' to the Kibana space ID if alerts live in another space.",
            ),
            FieldSpec(
                "detection_index",
                "Detection rule indexes",
                required=False,
                advanced=True,
                default="logs-*,winlogbeat-*,auditbeat-*,filebeat-*",
                help="Event indices that enabled detection rules search (ECS fields).",
            ),
            *TLS_FIELDS,
        ],
        factory=lambda cfg, cr, kw: ElasticSecurityConnector(
            **_endpoint_kw(cfg),
            username=cr.username,
            password=cr.password,
            api_key=cr.api_key,
            index_pattern=cfg.index_pattern,
            time_field=cfg.time_field,
            min_severity=cfg.min_severity,
            **kw,
        ),
        cursor_keys=("url", "index_pattern", "time_field"),
        setup=[
            "Create a role with read on .alerts-security.alerts-* and a dedicated user or API key.",
            "Allow the VEXORA host to reach port 9200.",
        ],
    ),
]
# SIEM vendors above; other connector kinds (threat intel, …) register themselves.
ALL: list[VendorSpec] = list(VENDORS)
BY_KEY = {(v.vendor, v.product): v for v in ALL}
BY_VENDOR = {v.vendor: v for v in ALL}


def register(specs: list[VendorSpec]) -> None:
    for s in specs:
        if (s.vendor, s.product) not in BY_KEY:
            ALL.append(s)
            BY_KEY[(s.vendor, s.product)] = s
            BY_VENDOR.setdefault(s.vendor, s)


def of_kind(kind: str) -> list[VendorSpec]:
    return [v for v in ALL if v.kind == kind]


def get(vendor: str, product: str | None = None) -> VendorSpec:
    spec = BY_KEY.get((vendor, product)) if product else BY_VENDOR.get(vendor)
    if spec is None:
        raise KeyError(f"unsupported connector {vendor}/{product}")
    return spec


def for_config(cfg: BaseModel) -> VendorSpec:
    for v in ALL:
        if type(cfg) is v.config_model:
            return v
    raise KeyError(f"no vendor for {type(cfg).__name__}")


def credential_identity(creds: BaseModel) -> str:
    """Non-secret label for audit logs (never the secret itself)."""
    if getattr(creds, "username", None):
        return str(creds.username)
    if getattr(creds, "api_key", None):
        return "api key"
    if isinstance(creds, TokenCredentials):
        return "SEC token"
    if "client_secret" in type(creds).model_fields:
        return "client secret"
    return "api key" if creds.model_dump() else "none"


# The import filter uses each SIEM's own scale (level, magnitude, urgency or severity).
INGEST_FILTER_FIELDS: dict[str, FieldSpec] = {
    "wazuh": FieldSpec(
        "min_rule_level",
        "Send alerts from rule level",
        "select",
        required=False,
        advanced=True,
        default="5",
        options=["0", "3", "5", "7"],
        option_labels={
            "0": "All levels",
            "3": "Level 3 and above",
            "5": "Level 5 and above",
            "7": "Level 7 and above",
        },
        help="Wazuh rule.level (0-15). Lower levels are not fetched. 7+ is VEXORA 'medium'.",
    ),
    "qradar": FieldSpec(
        "min_magnitude",
        "Send offenses from magnitude",
        "select",
        required=False,
        advanced=True,
        default="2",
        options=["1", "2", "4", "7"],
        option_labels={
            "1": "All magnitudes",
            "2": "Magnitude 2 and above (low+)",
            "4": "Magnitude 4 and above (medium+)",
            "7": "Magnitude 7 and above (high+)",
        },
        help="QRadar offense magnitude (1-10). Lower magnitudes are not fetched.",
    ),
    "splunk": FieldSpec(
        "min_urgency",
        "Send notables from urgency",
        "select",
        required=False,
        advanced=True,
        default="low",
        options=["informational", "low", "medium", "high"],
        option_labels={
            "informational": "All urgencies",
            "low": "Low and above",
            "medium": "Medium and above",
            "high": "High and above",
        },
        help="Splunk ES notable urgency. Lower urgencies are filtered in the search.",
    ),
    "elastic": FieldSpec(
        "min_severity",
        "Send alerts from severity",
        "select",
        required=False,
        advanced=True,
        default="low",
        options=["low", "medium", "high"],
        option_labels={
            "low": "All severities",
            "medium": "Medium and above",
            "high": "High and above",
        },
        help="Elastic Security rule severity (kibana.alert.severity).",
    ),
    "microsoft": FieldSpec(
        "min_severity",
        "Send alerts from severity",
        "select",
        required=False,
        advanced=True,
        default="Low",
        options=["Informational", "Low", "Medium", "High"],
        option_labels={
            "Informational": "All severities",
            "Low": "Low and above",
            "Medium": "Medium and above",
            "High": "High only",
        },
        help="Sentinel SecurityAlert AlertSeverity. Lower severities are filtered in the query.",
    ),
    "graylog": FieldSpec(
        "min_priority",
        "Send events from priority",
        "select",
        required=False,
        advanced=True,
        default="1",
        options=["1", "2", "3"],
        option_labels={
            "1": "All priorities",
            "2": "Normal and above (2+)",
            "3": "High and above (3+)",
        },
        help="Graylog event priority (1 low, 2 normal, 3 high, 4 critical).",
    ),
}
_TLS_KEYS = {f.key for f in TLS_FIELDS}
for _v in VENDORS:
    _f = INGEST_FILTER_FIELDS.get(_v.vendor) if _v.kind == "siem" else None
    if _f is not None and all(x.key != _f.key for x in _v.fields):
        _at = next((i for i, x in enumerate(_v.fields) if x.key in _TLS_KEYS), len(_v.fields))
        _v.fields.insert(_at, _f)


# Other connector kinds register themselves (imported last to avoid a cycle).
from vexora.automation.response import sources as _response_sources  # noqa: E402, F401
from vexora.integrations.storage import sources as _storage_sources  # noqa: E402, F401
from vexora.threat_intelligence.threat_intel import sources as _ti_sources  # noqa: E402, F401
