"""Output contracts for agent reasoning, and their strict JSON schemas.

Every field is required (no defaults) so the same schema works for Claude
structured outputs, OpenAI strict mode and Ollama ``format``. Length limits are
enforced after validation (``clip``), not in the schema, because providers
support different keyword subsets.
"""

from __future__ import annotations

import copy
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

Confidence = Literal["low", "medium", "high"]
EvidenceLabel = Literal["observed", "correlated", "ai_inferred"]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Finding(_Strict):
    statement: str
    evidence_ids: list[str]
    label: EvidenceLabel


class TriageAssessment(_Strict):
    verdict: Literal["likely_malicious", "suspicious", "likely_benign", "insufficient_evidence"]
    confidence: Confidence
    needs_investigation: bool
    summary: str
    findings: list[Finding]
    false_positive_considerations: list[str]
    missing_evidence: list[str]
    recommended_next_steps: list[str]


class TimelineEntry(_Strict):
    time: str
    evidence_id: str
    description: str


class Hypothesis(_Strict):
    hypothesis: str
    status: Literal["supported", "weak", "refuted", "untested"]
    supporting_evidence_ids: list[str]
    contradicting_evidence_ids: list[str]


class InvestigationReport(_Strict):
    assessment: Literal[
        "likely_compromise", "suspicious_activity", "benign_activity", "inconclusive"
    ]
    confidence: Confidence
    # the case verdict the evidence supports, with the reasoning (cites evidence ids)
    verdict: Literal["true_positive", "false_positive", "benign", "inconclusive"]
    verdict_rationale: str
    summary: str
    timeline: list[TimelineEntry]
    findings: list[Finding]
    hypotheses: list[Hypothesis]
    suggested_mitre_techniques: list[str]
    missing_evidence: list[str]
    recommended_next_steps: list[str]


class CopilotAnswer(_Strict):
    answer: str
    evidence_ids: list[str]
    confidence: Confidence
    limitations: list[str]
    follow_up_questions: list[str]


def strict_schema(model: type[BaseModel]) -> dict[str, Any]:
    """Pydantic JSON schema with refs inlined, titles removed, all objects closed."""
    raw = model.model_json_schema()
    defs = raw.pop("$defs", {})

    def walk(node: Any) -> Any:
        if isinstance(node, dict):
            if "$ref" in node:
                return walk(copy.deepcopy(defs[node["$ref"].rsplit("/", 1)[-1]]))
            out = {}
            for k, v in node.items():
                if k == "properties":  # keys here are field names, never annotations
                    out[k] = {name: walk(sub) for name, sub in v.items()}
                elif k not in ("title", "description"):
                    out[k] = walk(v)
            if out.get("type") == "object" and "properties" in out:
                out["additionalProperties"] = False
                out["required"] = list(out["properties"])
            return out
        if isinstance(node, list):
            return [walk(v) for v in node]
        return node

    return walk(raw)


def clip(value: Any, text_limit: int = 2000, list_limit: int = 30) -> Any:
    """Bound model output so a runaway answer cannot bloat stored results."""
    if isinstance(value, str):
        return value[:text_limit]
    if isinstance(value, list):
        return [clip(v, text_limit, list_limit) for v in value[:list_limit]]
    if isinstance(value, dict):
        return {k: clip(v, text_limit, list_limit) for k, v in value.items()}
    return value
