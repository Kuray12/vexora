"""Task Planning Engine + Agent Selection Engine.

Turns a classification into a small dependency graph of agent tasks. Agents
are selected per event class, never all at once. Conditions decide at run
time whether a step is needed, based on structured outputs of earlier steps
or on trigger facts. Every step carries the rationale shown to analysts.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from vexora.ai_intelligence.orchestration.classification import Classification
from vexora.ai_intelligence.orchestration.triggers import Trigger

PRIORITY_RANK = {"P1": 1, "P2": 2, "P3": 3, "P4": 4}


@dataclass
class PlannedStep:
    seq: int
    agent: str
    task: str
    rationale: str
    depends_on: list[int] = field(default_factory=list)
    conditions: list[dict[str, Any]] = field(default_factory=list)
    require_success: bool = True


@dataclass
class Plan:
    steps: list[PlannedStep]
    rejected_reason: str | None = None


# --- condition helpers -------------------------------------------------------


def needs_investigation(step: int) -> dict[str, Any]:
    return {
        "type": "step_output_in",
        "step": step,
        "field": "assessment",
        "values": ["needs_investigation"],
        "describe": f"step {step} assessed the event as needing investigation",
    }


def signal_any(*signals: str) -> dict[str, Any]:
    return {
        "type": "trigger_signal_any",
        "values": list(signals),
        "describe": f"trigger has any of signals {list(signals)}",
    }


def priority_at_least(p: str) -> dict[str, Any]:
    return {"type": "priority_at_least", "value": p, "describe": f"priority is {p} or higher"}


def evaluate(
    cond: dict[str, Any], *, trigger: dict[str, Any], priority: str, outputs: dict[int, Any]
) -> bool:
    kind = cond.get("type")
    if kind == "step_output_in":
        out = outputs.get(cond["step"]) or {}
        return out.get(cond["field"]) in cond["values"]
    if kind == "trigger_signal_any":
        return bool(set(trigger.get("signals", [])) & set(cond["values"]))
    if kind == "priority_at_least":
        return PRIORITY_RANK[priority] <= PRIORITY_RANK[cond["value"]]
    if kind == "any":
        return any(
            evaluate(c, trigger=trigger, priority=priority, outputs=outputs) for c in cond["of"]
        )
    raise ValueError(f"unknown condition type {kind!r}")


def any_of(*conds: dict[str, Any]) -> dict[str, Any]:
    return {"type": "any", "of": list(conds), "describe": " OR ".join(c["describe"] for c in conds)}


# --- routing table -----------------------------------------------------------

SCHEDULED_ROUTES: dict[str, tuple[str, str, str]] = {
    "threat_hunt": ("threat_hunter", "scheduled_hunt", "Scheduled hypothesis-driven hunt"),
    "detection_health": (
        "detection_engineer",
        "detection_health_check",
        "Scheduled detection rule health check",
    ),
    "intel_update": ("threat_intel_analyst", "intel_refresh", "Scheduled intelligence refresh"),
    "vulnerability_correlation": (
        "vulnerability_analyst",
        "vulnerability_correlation",
        "Scheduled CVE-to-asset correlation",
    ),
    "incident_reassessment": (
        "investigation_analyst",
        "incident_reassessment",
        "Scheduled reassessment of open incidents",
    ),
    "posture_report": ("reporting_analyst", "operations_report", "Scheduled SOC operations report"),
    "devsecops_review": ("devsecops_analyst", "pipeline_review", "Scheduled CI/CD security review"),
}


def _report_step(seq: int, deps: list[int]) -> PlannedStep:
    return PlannedStep(
        seq,
        "reporting_analyst",
        "incident_summary",
        "P1 events get an evidence-backed summary for the human escalation handover.",
        depends_on=deps,
        conditions=[priority_at_least("P1")],
        require_success=False,
    )


def plan(trigger: Trigger, c: Classification) -> Plan:
    ec = c.event_class
    S = PlannedStep

    if ec.startswith("scheduled:"):
        op = trigger.operation or ""
        if op not in SCHEDULED_ROUTES:
            return Plan([], f"unknown scheduled operation '{op}'")
        agent, task, why = SCHEDULED_ROUTES[op]
        return Plan([S(1, agent, task, why)])

    if ec == "authorized_assessment":
        scope = trigger.scope
        if scope is None:
            return Plan([], "assessment requests require an explicit authorised scope")
        if scope.valid_until <= datetime.now(UTC):
            return Plan([], "the authorised assessment scope has expired")
        return Plan(
            [
                S(
                    1,
                    "penetration_tester",
                    "scoped_assessment",
                    f"Authorised scope {scope.authorization_ref} covering "
                    f"{len(scope.targets)} target(s); intrusive actions still require an "
                    "approved execution policy.",
                )
            ]
        )

    if ec == "detection_quality":
        return Plan(
            [S(1, "detection_engineer", "rule_quality_review", "Detection rule quality signal.")]
        )

    if ec == "vulnerability_intelligence":
        return Plan(
            [
                S(
                    1,
                    "threat_intel_analyst",
                    "cve_intel_enrichment",
                    "Establish exploitation status and threat context of the vulnerability.",
                ),
                S(
                    2,
                    "vulnerability_analyst",
                    "exposure_risk_assessment",
                    "Correlate the vulnerability with assets and prioritise remediation.",
                    depends_on=[1],
                    require_success=False,
                ),
            ]
        )

    if ec == "threat_intelligence":
        return Plan(
            [
                S(
                    1,
                    "threat_intel_analyst",
                    "ioc_analysis",
                    "Assess indicator reliability and context.",
                ),
                S(
                    2,
                    "threat_hunter",
                    "ioc_sweep",
                    "New indicators warrant a retrospective sweep of available telemetry.",
                    depends_on=[1],
                    conditions=[signal_any("new_ioc")],
                ),
            ]
        )

    if ec == "authentication_attack":
        return Plan(
            [
                S(
                    1,
                    "triage_analyst",
                    "alert_triage",
                    "Every alert starts with triage and prioritisation.",
                ),
                S(
                    2,
                    "investigation_analyst",
                    "authentication_investigation",
                    "Reconstruct the authentication sequence across sources.",
                    depends_on=[1],
                    conditions=[needs_investigation(1)],
                ),
                S(
                    3,
                    "threat_hunter",
                    "credential_abuse_hunt",
                    "A successful login after failures or a P1 priority suggests possible "
                    "compromise; hunt for related activity.",
                    depends_on=[2],
                    conditions=[
                        any_of(
                            signal_any("successful_login_after_failures"), priority_at_least("P1")
                        )
                    ],
                ),
                _report_step(4, [1, 2, 3]),
            ]
        )

    if ec == "suspicious_execution":
        return Plan(
            [
                S(
                    1,
                    "triage_analyst",
                    "alert_triage",
                    "Every alert starts with triage and prioritisation.",
                ),
                S(
                    2,
                    "malware_analyst",
                    "execution_analysis",
                    "Suspicious script/process execution needs payload and behaviour analysis.",
                    depends_on=[1],
                    conditions=[needs_investigation(1)],
                ),
                S(
                    3,
                    "forensic_analyst",
                    "process_timeline",
                    "Reconstruct process lineage and preserve relevant artefacts.",
                    depends_on=[2],
                ),
                _report_step(4, [1, 2, 3]),
            ]
        )

    if ec == "malware":
        return Plan(
            [
                S(
                    1,
                    "triage_analyst",
                    "alert_triage",
                    "Every alert starts with triage and prioritisation.",
                ),
                S(
                    2,
                    "malware_analyst",
                    "malware_analysis",
                    "Analyse the detected sample and its behaviour.",
                    depends_on=[1],
                    conditions=[needs_investigation(1)],
                ),
                S(
                    3,
                    "threat_intel_analyst",
                    "hash_enrichment",
                    "Enrich hashes/indicators in parallel with sample analysis.",
                    depends_on=[1],
                    conditions=[needs_investigation(1)],
                ),
                S(
                    4,
                    "forensic_analyst",
                    "host_artifact_review",
                    "Correlate malware findings with host artefacts.",
                    depends_on=[2, 3],
                    require_success=False,
                ),
                _report_step(5, [1, 2, 3, 4]),
            ]
        )

    if ec == "lateral_movement":
        return Plan(
            [
                S(
                    1,
                    "investigation_analyst",
                    "lateral_movement_investigation",
                    "Lateral movement skips basic triage: reconstruct the movement path directly.",
                ),
                S(
                    2,
                    "threat_hunter",
                    "lateral_movement_hunt",
                    "Search for further hosts touched by the same identities/techniques.",
                    depends_on=[1],
                ),
                S(
                    3,
                    "incident_responder",
                    "containment_recommendation",
                    "Prepare containment options (recommendation only; execution needs approval).",
                    depends_on=[2],
                ),
                _report_step(4, [1, 2, 3]),
            ]
        )

    if ec == "network_threat":
        return Plan(
            [
                S(
                    1,
                    "triage_analyst",
                    "alert_triage",
                    "Every alert starts with triage and prioritisation.",
                ),
                S(
                    2,
                    "threat_intel_analyst",
                    "destination_enrichment",
                    "Enrich the remote destination involved.",
                    depends_on=[1],
                    conditions=[needs_investigation(1)],
                ),
                S(
                    3,
                    "investigation_analyst",
                    "network_investigation",
                    "Correlate network activity with host and identity context.",
                    depends_on=[2],
                ),
                _report_step(4, [1, 2, 3]),
            ]
        )

    # generic_alert
    return Plan(
        [
            S(1, "triage_analyst", "alert_triage", "No specific pattern matched; triage first."),
            S(
                2,
                "investigation_analyst",
                "general_investigation",
                "Investigate only if triage finds it necessary.",
                depends_on=[1],
                conditions=[needs_investigation(1)],
            ),
        ]
    )
