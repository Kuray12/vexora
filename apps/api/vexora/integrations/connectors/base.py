"""Common connector contract. Vendor adapters implement ``SIEMConnector``."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Protocol


@dataclass
class CheckResult:
    key: str
    label: str
    ok: bool
    detail: str


@dataclass
class TestResult:
    ok: bool
    checks: list[CheckResult]
    version: str | None = None
    certificate: dict[str, Any] | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "version": self.version,
            "certificate": self.certificate,
            "checks": [c.__dict__ for c in self.checks],
        }


@dataclass
class RawEvent:
    source_event_id: str
    source_ref: str
    document: dict[str, Any]
    sort: list[Any]
    time_ms: int | None = None  # source event time (epoch ms) used for the sync cursor


@dataclass
class FetchPage:
    events: list[RawEvent]
    next_token: Any | None  # opaque continuation token; None = no more pages


@dataclass
class CanonicalAlert:
    source_vendor: str
    source_product: str
    source_event_id: str
    source_ref: str
    source_alert_id: str | None
    event_time: datetime
    event_time_raw: str | None
    severity: str
    source_severity: str
    source_level: int | None
    title: str
    rule_id: str | None
    rule_groups: list[str]
    category: str
    signals: list[str]
    mitre_techniques: list[str]
    mitre_tactics: list[str]
    entities: list[dict[str, str]]
    asset: str | None
    raw: dict[str, Any]
    raw_truncated: bool = False
    extra: dict[str, Any] = field(default_factory=dict)


class ConnectorError(Exception):
    """Integration failure with an operator-readable message (no secrets)."""


class SIEMConnector(Protocol):
    vendor: str
    product: str

    async def test_connection(self) -> TestResult: ...

    async def fetch_page(self, since_ms: int, token: Any | None, size: int) -> FetchPage: ...

    def normalize(self, event: RawEvent) -> CanonicalAlert: ...

    async def aclose(self) -> None: ...
