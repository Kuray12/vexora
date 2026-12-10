"""Event Classification Engine.

Deterministic and explainable. The priority score is a rule-based ordinal
ranking, NOT a probability; every point is traced to a reason.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from vexora.ai_intelligence.orchestration.triggers import Trigger

SEVERITY_POINTS = {
    "critical": 40,
    "high": 30,
    "medium": 20,
    "low": 10,
    "informational": 5,
    "unknown": 15,
}
CRITICALITY_POINTS = {"critical": 25, "high": 15, "medium": 5, "low": 0, "unknown": 0}
SIGNAL_POINTS = {
    "successful_login_after_failures": 20,
    "privileged_account": 15,
    "lateral_movement": 20,
    "remote_service_creation": 15,
    "credential_access": 15,
    "data_exfiltration": 25,
    "outbound_c2": 20,
    "known_exploited": 20,
    "malware_detected": 15,
    "encoded_powershell": 10,
}
PRIORITY_THRESHOLDS = (("P1", 70), ("P2", 50), ("P3", 30))


@dataclass
class Classification:
    event_class: str
    priority: str
    score: int
    reasons: list[str] = field(default_factory=list)
    escalate: bool = False
    escalation_reason: str | None = None

    def as_dict(self) -> dict[str, object]:
        return {
            "event_class": self.event_class,
            "priority": self.priority,
            "score": self.score,
            "score_kind": "rule_based_ordinal (not a probability)",
            "reasons": self.reasons,
            "escalate": self.escalate,
            "escalation_reason": self.escalation_reason,
        }


def _event_class(t: Trigger) -> tuple[str, str]:
    s = set(t.signals)
    if t.kind == "scheduled_operation":
        return f"scheduled:{t.operation}", f"scheduled operation '{t.operation}'"
    if t.kind == "assessment_request":
        return "authorized_assessment", "security assessment request"
    if t.kind == "detection_quality" or s & {"rule_noisy", "rule_failing"}:
        return "detection_quality", "detection rule quality signal"
    if t.kind == "vulnerability" or s & {"cve_published", "known_exploited"}:
        return "vulnerability_intelligence", "vulnerability intelligence"
    if t.kind == "threat_intel":
        return "threat_intelligence", "threat intelligence indicator"
    # security_alert
    if t.category == "lateral_movement" or s & {"lateral_movement", "remote_service_creation"}:
        return "lateral_movement", "lateral movement category/signals"
    if t.category == "malware" or s & {"malware_detected", "hash_match"}:
        return "malware", "malware category/signals"
    if s & {"encoded_powershell", "script_execution", "suspicious_parent_process"}:
        return "suspicious_execution", "suspicious execution signals"
    if t.category == "authentication" and s & {
        "brute_force",
        "password_spray",
        "successful_login_after_failures",
    }:
        return "authentication_attack", "authentication attack signals"
    if s & {"outbound_c2", "data_exfiltration"}:
        return "network_threat", "network threat signals"
    return "generic_alert", "no specific pattern matched"


def classify(t: Trigger) -> Classification:
    event_class, why = _event_class(t)
    reasons = [f"class '{event_class}': {why}"]
    score = SEVERITY_POINTS[t.source_severity]
    reasons.append(f"+{score} source severity '{t.source_severity}' (preserved from source)")
    crit = CRITICALITY_POINTS[t.asset_criticality]
    if crit:
        score += crit
        reasons.append(f"+{crit} asset criticality '{t.asset_criticality}'")
    for sig in t.signals:
        pts = SIGNAL_POINTS.get(sig)
        if pts:
            score += pts
            reasons.append(f"+{pts} signal '{sig}'")
    score = min(score, 100)
    priority = next((p for p, th in PRIORITY_THRESHOLDS if score >= th), "P4")
    reasons.append(f"score {score} → {priority}")

    escalate, esc_reason = False, None
    if priority == "P1":
        escalate, esc_reason = True, "P1 priority requires human analyst review"
    elif "privileged_account" in t.signals and "successful_login_after_failures" in t.signals:
        escalate = True
        esc_reason = "possible privileged account compromise requires human review"
    return Classification(event_class, priority, score, reasons, escalate, esc_reason)
