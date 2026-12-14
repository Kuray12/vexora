"""Structured input to the Orchestrator.

Routing decisions use ONLY the enumerated, structured fields below. Free text
(``title``) is untrusted, kept for display, and never influences routing, so
instructions embedded in telemetry cannot steer the Orchestrator.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

TriggerKind = Literal[
    "security_alert",
    "threat_intel",
    "vulnerability",
    "detection_quality",
    "assessment_request",
    "scheduled_operation",
]
Category = Literal[
    "authentication",
    "process_execution",
    "network",
    "malware",
    "lateral_movement",
    "data_access",
    "vulnerability",
    "detection_rule",
    "application",
    "other",
]
Severity = Literal["critical", "high", "medium", "low", "informational", "unknown"]
Criticality = Literal["critical", "high", "medium", "low", "unknown"]
Signal = Literal[
    "brute_force",
    "password_spray",
    "successful_login_after_failures",
    "privileged_account",
    "encoded_powershell",
    "script_execution",
    "suspicious_parent_process",
    "malware_detected",
    "hash_match",
    "lateral_movement",
    "remote_service_creation",
    "credential_access",
    "outbound_c2",
    "data_exfiltration",
    "new_ioc",
    "cve_published",
    "known_exploited",
    "rule_noisy",
    "rule_failing",
]
SIGNALS: tuple[str, ...] = Signal.__args__  # type: ignore[attr-defined]

ScheduledOperationType = Literal[
    "threat_hunt",
    "detection_health",
    "intel_update",
    "vulnerability_correlation",
    "incident_reassessment",
    "posture_report",
    "devsecops_review",
]


class EntityRef(BaseModel):
    model_config = ConfigDict(extra="forbid")
    type: Literal["user", "host", "ip", "domain", "url", "process", "file_hash", "cve"]
    value: str = Field(min_length=1, max_length=512)


class AssessmentScope(BaseModel):
    """Explicit authorisation required before any security assessment is planned."""

    model_config = ConfigDict(extra="forbid")
    authorization_ref: str = Field(min_length=3, max_length=200)
    targets: list[str] = Field(min_length=1, max_length=50)
    valid_until: datetime


class Trigger(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: TriggerKind
    category: Category = "other"
    source_severity: Severity = "unknown"
    asset_criticality: Criticality = "unknown"
    signals: list[Signal] = Field(default_factory=list, max_length=len(SIGNALS))
    title: str = Field(default="", max_length=300)  # untrusted, display only
    source: str = Field(default="manual", max_length=64)
    source_ref: str | None = Field(default=None, max_length=256)
    entities: list[EntityRef] = Field(default_factory=list, max_length=50)
    mitre_techniques: list[str] = Field(default_factory=list, max_length=20)
    scope: AssessmentScope | None = None
    operation: ScheduledOperationType | None = None

    @field_validator("mitre_techniques")
    @classmethod
    def _mitre(cls, v: list[str]) -> list[str]:
        import re

        pat = re.compile(r"^T\d{4}(\.\d{3})?$")
        for t in v:
            if not pat.match(t):
                raise ValueError(f"invalid MITRE ATT&CK technique id: {t}")
        return v

    @field_validator("signals")
    @classmethod
    def _dedupe(cls, v: list[str]) -> list[str]:
        return list(dict.fromkeys(v))
