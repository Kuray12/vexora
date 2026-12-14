"""Specialised agent workforce: definitions, dependencies and handlers.

Agents never run on their own. The Orchestrator assigns them bounded tasks
and records every execution. An agent whose external dependency (telemetry,
model gateway, sandbox, ...) is not available raises ``BlockedDependency``,
and the step is recorded as BLOCKED. Output is never simulated.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import asdict, dataclass, field
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.ai_intelligence.orchestration.classification import SIGNAL_POINTS
from vexora.ai_intelligence.orchestration.models import AgentDefinition

# --------------------------------------------------------------------------- #
# External dependencies
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class Dependency:
    key: str
    label: str
    how_to_enable: str


DEPENDENCIES: dict[str, Dependency] = {
    d.key: d
    for d in (
        Dependency(
            "telemetry",
            "Security telemetry source (SIEM connector)",
            "Integrations → SIEM Connectors",
        ),
        Dependency(
            "detection_source", "SIEM detection-rule API access", "Integrations → SIEM Connectors"
        ),
        Dependency(
            "llm", "AI model gateway with a configured provider", "Integrations → LLM Providers"
        ),
        Dependency(
            "threat_intel_source",
            "Threat intelligence source integration",
            "Integrations → Threat Intelligence Sources",
        ),
        Dependency(
            "vulnerability_source",
            "Vulnerability data source (NVD/KEV/scanner)",
            "Integrations → SIEM vulnerability detector or NVD / CISA KEV",
        ),
        Dependency(
            "malware_sandbox",
            "Authorised, isolated malware sandbox integration",
            "Not available yet",
        ),
        Dependency(
            "response_integration",
            "Approved EDR/firewall response integration",
            "Integrations → EDR / XDR or Network Security",
        ),
        Dependency(
            "assessment_policy",
            "Approved, isolated assessment execution policy",
            "Not available yet",
        ),
        Dependency("ci_integration", "CI/CD and repository integration", "Not available yet"),
        Dependency(
            "agent_implementation",
            "Agent reasoning implementation",
            "Not available yet for this agent",
        ),
    )
}


# Probed state per process, refreshed from the database by ``refresh_dependencies``
# (worker loop, API status endpoints, before each step execution).
_STATE: dict[str, bool] = {}


async def refresh_dependencies(db: Any) -> None:
    from vexora.ai_intelligence.llm.gateway import llm_available
    from vexora.integrations.connectors.service import telemetry_available
    from vexora.threat_intelligence.threat_intel.service import ti_available

    _STATE["telemetry"] = await telemetry_available(db)
    _STATE["llm"] = await llm_available(db)
    _STATE["threat_intel_source"] = await ti_available(db)
    from vexora.threat_intelligence.vulnerabilities.service import vuln_available

    _STATE["vulnerability_source"] = await vuln_available(db)


def dependency_available(key: str) -> bool:
    """Whether an external dependency is configured and healthy.

    ``telemetry`` reflects a recently successful SIEM connector sync. All other
    integrations do not exist yet and report False until they ship a probe.
    """
    return _STATE.get(key, False)


def dependency_status() -> list[dict[str, Any]]:
    return [{**asdict(d), "available": dependency_available(d.key)} for d in DEPENDENCIES.values()]


class BlockedDependency(Exception):
    def __init__(self, missing: list[str]) -> None:
        self.missing = missing
        super().__init__(", ".join(missing))


# --------------------------------------------------------------------------- #
# Agent specifications
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class AgentSpec:
    key: str
    name: str
    description: str
    responsibilities: tuple[str, ...]
    task_types: tuple[str, ...]
    skills: tuple[str, ...]
    tools: tuple[str, ...]  # strict allowlist; nothing else may be invoked
    requires: tuple[str, ...]  # mandatory external dependencies
    max_autonomy_tier: int = 0  # 0 = read-only intelligence
    timeout_seconds: int = 120
    max_attempts: int = 3
    version: str = "0.1.0"
    deterministic_mode: str | None = None  # what it can do without a model
    extra: dict[str, Any] = field(default_factory=dict)

    def spec_json(self) -> dict[str, Any]:
        return {
            "responsibilities": list(self.responsibilities),
            "task_types": list(self.task_types),
            "skills": list(self.skills),
            "tools": list(self.tools),
            "requires": list(self.requires),
            "max_autonomy_tier": self.max_autonomy_tier,
            "deterministic_mode": self.deterministic_mode,
            "output_contract": [
                "summary",
                "assessment",
                "evidence[label: observed|correlated|ai_inferred|unknown|not_verified]",
                "limitations",
                "missing_evidence",
                "recommended_next_steps",
            ],
        }


AGENTS: tuple[AgentSpec, ...] = (
    AgentSpec(
        "triage_analyst",
        "Triage Analyst",
        "Classifies and prioritises alerts and decides whether investigation is needed.",
        (
            "Alert classification",
            "Severity assessment",
            "False-positive assessment",
            "Alert enrichment",
            "Prioritisation",
        ),
        ("alert_triage",),
        ("rule_based_scoring", "ioc_enrichment", "false_positive_review"),
        ("read_trigger", "read_events", "read_threat_intel"),
        (),
        timeout_seconds=60,
        deterministic_mode="Rule-based pre-assessment from structured trigger fields "
        "(no telemetry or model required); adds an AI assessment of the linked alert when "
        "an AI provider is active.",
    ),
    AgentSpec(
        "investigation_analyst",
        "Investigation Analyst",
        "Reconstructs events across sources and correlates entities.",
        (
            "Cross-source investigation",
            "Event reconstruction",
            "Entity correlation",
            "Attack sequence analysis",
        ),
        (
            "authentication_investigation",
            "general_investigation",
            "lateral_movement_investigation",
            "network_investigation",
            "incident_reassessment",
        ),
        ("timeline_reconstruction", "entity_correlation", "attack_graph_analysis"),
        ("read_events", "search_events", "read_entities", "write_graph_observations"),
        ("telemetry", "llm"),
        timeout_seconds=600,
    ),
    AgentSpec(
        "incident_responder",
        "Incident Responder",
        "Plans containment and, only after approval, executes and verifies response.",
        (
            "Response planning",
            "Containment recommendations",
            "Approved response execution",
            "Post-action verification",
        ),
        ("containment_recommendation", "response_execution", "response_verification"),
        ("response_planning",),
        ("read_events", "read_entities", "request_approval"),
        ("telemetry", "llm"),
        max_autonomy_tier=0,
        timeout_seconds=300,
        extra={
            "note": "Tier 2/3 autonomous execution is not available; "
            "every action needs human approval."
        },
    ),
    AgentSpec(
        "threat_hunter",
        "Threat Hunter",
        "Runs hypothesis-driven and scheduled hunts over available telemetry.",
        (
            "Hypothesis-driven hunting",
            "Scheduled hunting",
            "IOC and behaviour searches",
            "MITRE ATT&CK mapping",
        ),
        ("credential_abuse_hunt", "lateral_movement_hunt", "ioc_sweep", "scheduled_hunt"),
        ("hunting_query_generation", "mitre_mapping"),
        ("search_events", "read_entities"),
        ("telemetry",),
        timeout_seconds=900,
    ),
    AgentSpec(
        "malware_analyst",
        "Malware Analyst",
        "Analyses malware alerts, hashes and behaviour via authorised sandboxes only.",
        (
            "Malware alert analysis",
            "Hash and metadata enrichment",
            "Static/behavioural analysis via authorised sandbox",
            "Suspicious behaviour identification",
        ),
        ("malware_analysis", "execution_analysis"),
        ("hash_enrichment", "behaviour_analysis"),
        ("read_events", "read_threat_intel", "submit_to_sandbox"),
        ("telemetry", "llm"),
        timeout_seconds=900,
        extra={"note": "Never executes samples outside an authorised isolated sandbox."},
    ),
    AgentSpec(
        "detection_engineer",
        "Detection Engineer",
        "Develops, validates and tunes detection rules (proposals only).",
        (
            "Detection rule development",
            "Rule validation",
            "Rule quality assessment",
            "Noise and false-positive analysis",
            "Tuning recommendations",
        ),
        ("rule_quality_review", "detection_health_check"),
        ("sigma_validation", "rule_noise_analysis"),
        ("read_detection_rules", "read_alert_stats"),
        ("detection_source",),
        timeout_seconds=300,
        extra={"note": "Never deploys rules; changes follow proposal→approval→deployment."},
    ),
    AgentSpec(
        "threat_intel_analyst",
        "Threat Intelligence Analyst",
        "Enriches indicators and assesses intelligence confidence.",
        (
            "External intelligence enrichment",
            "IOC analysis",
            "Threat actor context",
            "Campaign correlation",
            "Intelligence confidence assessment",
        ),
        (
            "ioc_analysis",
            "hash_enrichment",
            "destination_enrichment",
            "cve_intel_enrichment",
            "intel_refresh",
        ),
        ("ioc_enrichment", "source_reliability"),
        ("read_threat_intel",),
        ("threat_intel_source",),
        timeout_seconds=180,
    ),
    AgentSpec(
        "forensic_analyst",
        "Forensic Analyst",
        "Plans evidence collection and reconstructs artefact timelines.",
        (
            "Evidence collection planning",
            "Evidence preservation",
            "Timeline reconstruction",
            "Forensic artefact correlation",
        ),
        ("process_timeline", "host_artifact_review"),
        ("timeline_reconstruction",),
        ("read_events", "read_entities"),
        ("telemetry", "llm"),
        timeout_seconds=600,
    ),
    AgentSpec(
        "vulnerability_analyst",
        "Vulnerability Analyst",
        "Correlates CVEs with assets and prioritises remediation.",
        (
            "CVE correlation",
            "Asset exposure assessment",
            "Exploitability analysis",
            "Risk prioritisation",
        ),
        ("exposure_risk_assessment", "vulnerability_correlation"),
        ("cve_analysis",),
        ("read_vulnerabilities", "read_assets"),
        ("vulnerability_source",),
        timeout_seconds=300,
    ),
    AgentSpec(
        "penetration_tester",
        "Penetration Tester",
        "Performs scoped, explicitly authorised security assessments only.",
        (
            "Authorised security assessment",
            "Attack surface assessment",
            "Validation of suspected vulnerabilities",
            "Scoped testing",
            "Findings and remediation",
        ),
        ("scoped_assessment",),
        ("scope_validation",),
        ("read_scope",),
        ("assessment_policy",),
        max_attempts=1,
        timeout_seconds=1800,
        extra={
            "note": "Planner refuses to schedule without a valid authorised scope; no "
            "intrusive action without an approved execution policy."
        },
    ),
    AgentSpec(
        "devsecops_analyst",
        "DevSecOps Analyst",
        "Reviews CI/CD, dependency, container and configuration security.",
        (
            "CI/CD security review",
            "Dependency risk analysis",
            "Container/configuration security",
            "Secure development recommendations",
        ),
        ("pipeline_review",),
        ("dependency_risk",),
        ("read_repositories",),
        ("ci_integration",),
        timeout_seconds=600,
    ),
    AgentSpec(
        "reporting_analyst",
        "Reporting Analyst",
        "Produces evidence-backed incident, executive and operations reports.",
        (
            "Incident reports",
            "Executive summaries",
            "Technical investigation reports",
            "SOC operational reports",
        ),
        ("incident_summary", "operations_report"),
        ("report_generation",),
        ("read_run_results", "read_audit_summary"),
        ("llm",),
        timeout_seconds=300,
    ),
)
AGENT_INDEX: dict[str, AgentSpec] = {a.key: a for a in AGENTS}


async def sync_agents(db: AsyncSession) -> int:
    """Upsert code-defined agents. Admin-tunable fields (enabled, limits) are preserved."""
    existing = {a.key: a for a in (await db.scalars(select(AgentDefinition))).all()}
    for spec in AGENTS:
        row = existing.get(spec.key)
        if row is None:
            db.add(
                AgentDefinition(
                    key=spec.key,
                    name=spec.name,
                    version=spec.version,
                    description=spec.description,
                    spec=spec.spec_json(),
                    enabled=True,
                    timeout_seconds=spec.timeout_seconds,
                    max_attempts=spec.max_attempts,
                )
            )
        else:
            row.name, row.version = spec.name, spec.version
            row.description, row.spec = spec.description, spec.spec_json()
    await db.flush()
    return len(AGENTS)


# --------------------------------------------------------------------------- #
# Handlers
# --------------------------------------------------------------------------- #


@dataclass
class StepContext:
    agent: AgentSpec
    task_type: str
    trigger: dict[str, Any]
    classification: dict[str, Any]
    prior_outputs: dict[int, Any]
    run_id: Any = None  # uuid.UUID of the orchestration run
    step_seq: int | None = None
    # runs of the enabled tool skills assigned to this agent (skills/auto.py)
    skill_results: list[dict[str, Any]] = field(default_factory=list)


Handler = Callable[[StepContext], Awaitable[dict[str, Any]]]


def missing_dependencies(spec: AgentSpec) -> list[str]:
    return [d for d in spec.requires if not dependency_available(d)]


async def default_handler(ctx: StepContext) -> dict[str, Any]:
    missing = missing_dependencies(ctx.agent)
    if missing:
        raise BlockedDependency(missing)
    # Dependencies are available but no reasoning implementation is registered
    # yet: report it as a missing dependency instead of simulating output.
    raise BlockedDependency(["agent_implementation"])


async def triage_handler(ctx: StepContext) -> dict[str, Any]:
    """Deterministic rule-based pre-assessment (no model, no telemetry).

    It only restates and weighs the structured facts supplied by the trigger.
    Those facts are source-reported and have not been verified against
    telemetry, so the evidence is labelled ``not_verified``.
    """
    priority = ctx.classification["priority"]
    signals = ctx.trigger.get("signals", [])
    strong = [s for s in signals if SIGNAL_POINTS.get(s, 0) >= 15]
    needs = priority in ("P1", "P2") or bool(strong)
    reasons = [f"priority {priority} from rule-based classification"]
    if strong:
        reasons.append(f"high-weight signals present: {', '.join(strong)}")
    limitations = [
        f"{DEPENDENCIES[d].label} not available ({DEPENDENCIES[d].how_to_enable})"
        for d in ("telemetry", "llm", "threat_intel_source")
        if not dependency_available(d)
    ]
    return {
        "method": "rule_based",
        "ai_used": False,
        "assessment": "needs_investigation" if needs else "low_priority_review",
        "summary": (
            "Investigation recommended based on priority and reported signals."
            if needs
            else "Low priority: no high-weight signals; queue for routine review."
        ),
        "reasons": reasons,
        "evidence": [
            {"label": "not_verified", "description": f"source-reported signal '{s}'"}
            for s in signals
        ]
        + [
            {"label": "not_verified", "description": f"reported entity {e['type']}={e['value']}"}
            for e in ctx.trigger.get("entities", [])
        ],
        "limitations": limitations,
        "missing_evidence": ["raw source events", "historical context for involved entities"],
        "recommended_next_steps": (
            ["Investigate involved entities across available sources"]
            if needs
            else ["Review during routine queue processing"]
        ),
    }


HANDLERS: dict[str, Handler] = {"triage_analyst": triage_handler}


def handler_for(agent_key: str) -> Handler:
    # AI handlers (vexora.ai_intelligence.orchestration.reasoning) register themselves into HANDLERS
    # when the engine module is imported.
    return HANDLERS.get(agent_key, default_handler)
