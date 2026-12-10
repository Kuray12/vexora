"""AI reasoning for agents: Triage Analyst and Investigation Analyst.

The model only analyses evidence VEXORA collected itself. Every citation is
checked against the evidence pack after the call; unknown ids are removed and
reported in ``validation``. Nothing here executes an action.
"""

from __future__ import annotations

import re
from typing import Any

from vexora.ai_intelligence.llm import evidence as ev
from vexora.ai_intelligence.llm import gateway
from vexora.ai_intelligence.llm.schemas import InvestigationReport, TriageAssessment
from vexora.ai_intelligence.orchestration import agents as ag
from vexora.db.session import get_sessionmaker

MITRE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")

TRIAGE_SYSTEM = """Task: alert triage for a SOC Level 1 queue.
Decide whether the primary alert(s) need investigation. Consider the entity history \
(how often this entity and rule fired in the last 7 days) when judging benign, routine \
activity versus something unusual. A rule firing often on the same host can still be \
malicious; say what would distinguish the two."""

TRIAGE_INSTRUCTIONS = """Assess the primary alert(s) in the evidence.
Return: verdict, confidence, whether investigation is needed, a short summary (max 3 \
sentences), findings with evidence ids, false-positive considerations, missing evidence \
and recommended next steps for an analyst."""

INVESTIGATION_SYSTEM = """Task: investigation of a security alert using related alerts \
that share entities (hosts, users, IPs) within +/- 24 hours.
Reconstruct what happened in time order, test hypotheses (including benign explanations) \
against the evidence, and state clearly what cannot be concluded.
Correlate before deciding: group the events by host, user, IP, process and time, and ask \
whether together they form one sequence (for example failed logins, then a success, then \
privilege use) or unrelated noise. Apply the methodology of the skills provided below.
Decide one verdict for the case:
- true_positive: the evidence shows malicious or unauthorised activity that happened.
- false_positive: the detection fired, but the activity is not what the rule describes \
(misfire, mis-parsed log, wrong match).
- benign: the activity is real and is what the rule describes, but it is authorised or \
expected (administration, patching, scanners, backups).
- inconclusive: the evidence cannot separate these; say what would.
Never guess: without enough evidence the verdict is inconclusive."""

INVESTIGATION_INSTRUCTIONS = """Investigate the primary alert(s) using all evidence items.
Return: assessment, confidence, verdict with verdict_rationale (2-4 sentences that cite \
evidence ids such as A1, explaining the correlation that supports the verdict), summary, \
a timeline in time order of at most 15 entries (one per distinct step of the activity, \
using the exact time and id of its first evidence item; fold repeated events of the same \
kind, e.g. 30 failed logins from one address, into one entry that states how many), at \
most 8 findings, at most 4 hypotheses with supporting and contradicting evidence ids, \
MITRE ATT&CK technique ids you suggest (format T1234 or T1234.001), missing evidence and \
at most 8 recommended next steps. Be concise: large alert bursts must not make the report \
longer. Recommendations only; nothing is executed."""


def _check_findings(
    findings: list[dict[str, Any]], pack: ev.EvidencePack, notes: list[str]
) -> list[dict[str, Any]]:
    out = []
    for f in findings:
        valid, invalid = ev.verify_citations(f.get("evidence_ids") or [], pack)
        if invalid:
            notes.append(f"removed unknown evidence ids {invalid} from a finding")
        label = f.get("label")
        if not valid and label in ("observed", "correlated"):
            notes.append("finding without valid evidence relabelled as ai_inferred")
            label = "ai_inferred"
        out.append(
            {
                **f,
                "evidence_ids": valid,
                "label": label,
                "alert_ids": [str(pack.ids[i]) for i in valid],
            }
        )
    return out


def _evidence_refs(pack: ev.EvidencePack) -> dict[str, str]:
    return {k: str(v) for k, v in pack.ids.items()}


async def _guidance(ctx: ag.StepContext) -> tuple[str, list[dict[str, Any]]]:
    """Methodology from enabled skills assigned to this agent (empty when none)."""
    from vexora.ai_intelligence.skills import guidance

    async with get_sessionmaker()() as db:
        return await guidance.for_agent(db, ctx.agent.key, (ctx.trigger or {}).get("category"))


SKILL_RESULTS_NOTE = (
    "\n\nThe evidence may include skill_results: outputs of read-only VEXORA skills run for "
    "this step on the alert's entities (threat intelligence, related alerts, entity history, "
    "vulnerabilities). Use them as context. Cite only evidence ids of alerts (A1, ...); a skill "
    "result that found nothing is not proof of safety."
)


def _with_skills(
    ctx: ag.StepContext, pack: ev.EvidencePack
) -> tuple[dict[str, Any], list[tuple[str, str]], str]:
    """Evidence payload, sensitive values and extra instructions incl. the skill results."""
    from vexora.ai_intelligence.skills import auto
    from vexora.ai_intelligence.skills.tools import _sensitive_values

    payload = pack.as_payload()
    results = auto.for_prompt(ctx.skill_results)
    if not results:
        return payload, pack.sensitive, ""
    payload["skill_results"] = results
    # values the skills returned (hosts, IPs, users of related alerts) are masked as well
    return payload, [*pack.sensitive, *_sensitive_values(results)], SKILL_RESULTS_NOTE


async def triage_handler(ctx: ag.StepContext) -> dict[str, Any]:
    out = await ag.triage_handler(ctx)  # deterministic baseline, always produced
    if ctx.run_id is None:
        return out
    async with get_sessionmaker()() as db:
        pack = await ev.build(db, run_id=ctx.run_id, trigger=ctx.trigger, related_limit=0)
    if pack.ti_matches:
        # A known-bad indicator on the alert's own entities always warrants investigation.
        out["assessment"] = "needs_investigation"
        out["reasons"].append(
            f"{len(pack.ti_matches)} threat intelligence match(es) on alert entities"
        )
        out["evidence"] += [
            {
                "label": "correlated",
                "description": f"{m['indicator_type']} {m['value']} listed by {m['source']}"
                + (f" ({m['threat']})" if m["threat"] else ""),
            }
            for m in pack.ti_matches[:10]
        ]
        out["threat_intel_matches"] = pack.ti_matches[:20]
        out["limitations"] = [x for x in out["limitations"] if "Threat intelligence" not in x]
    if not ag.dependency_available("llm"):
        return out
    if pack.empty:
        out["limitations"].append("AI triage skipped: no ingested alert is linked to this run")
        return out
    guidance, skills_used = await _guidance(ctx)
    payload, sensitive, note = _with_skills(ctx, pack)
    try:
        res = await gateway.generate(
            task="alert_triage",
            output_model=TriageAssessment,
            system=TRIAGE_SYSTEM,
            instructions=TRIAGE_INSTRUCTIONS + note + guidance,
            evidence=payload,
            sensitive=sensitive,
            run_id=ctx.run_id,
            step_seq=ctx.step_seq,
            effort="low",
        )
    except (gateway.LLMUnavailable, gateway.LLMBudgetExceeded, gateway.LLMCallFailed) as exc:
        out["limitations"].append(f"AI assessment unavailable: {exc}")
        return out
    notes: list[str] = []
    ai = res.output
    ai["findings"] = _check_findings(ai["findings"], pack, notes)
    rule_needs = out["assessment"] == "needs_investigation"
    # Conservative merge: either the rules or the model can escalate; neither alone can dismiss.
    needs = rule_needs or ai["needs_investigation"]
    out.update(
        {
            "method": "rule_based+ai",
            "ai_used": True,
            "skills_applied": skills_used,
            "assessment": "needs_investigation" if needs else "low_priority_review",
            "summary": ai["summary"],
            "ai_assessment": ai,
            "ai": {
                "invocation_id": str(res.invocation_id),
                "provider": res.provider_name,
                "model": res.model,
                "pseudonymized": res.pseudonymized,
                "entities_masked": res.entities_masked,
            },
            "evidence_refs": _evidence_refs(pack),
            "validation": notes,
        }
    )
    out["evidence"] = out["evidence"] + [
        {"label": f["label"], "description": f["statement"], "evidence_ids": f["evidence_ids"]}
        for f in ai["findings"]
    ]
    out["missing_evidence"] = list(dict.fromkeys(out["missing_evidence"] + ai["missing_evidence"]))
    out["recommended_next_steps"] = list(
        dict.fromkeys(ai["recommended_next_steps"] + out["recommended_next_steps"])
    )
    out["limitations"] = [x for x in out["limitations"] if "AI model gateway" not in x]
    if rule_needs and not ai["needs_investigation"]:
        out["reasons"].append(
            "AI considered investigation unnecessary, but rule-based priority requires it"
        )
    return out


async def investigation_handler(ctx: ag.StepContext) -> dict[str, Any]:
    missing = ag.missing_dependencies(ctx.agent)
    if missing:
        raise ag.BlockedDependency(missing)
    async with get_sessionmaker()() as db:
        pack = await ev.build(db, run_id=ctx.run_id, trigger=ctx.trigger, related_limit=40)
    if pack.empty:
        # Nothing to analyse: say so instead of letting a model speculate.
        return {
            "method": "evidence_check",
            "ai_used": False,
            "assessment": "inconclusive",
            "verdict": "inconclusive",
            "verdict_rationale": "No evidence is available to correlate.",
            "summary": "No ingested alerts match this run or its entities; "
            "nothing to investigate yet.",
            "evidence": [],
            "limitations": ["no evidence available in VEXORA for these entities"],
            "missing_evidence": ["alerts or events for the reported entities"],
            "recommended_next_steps": [
                "Check that the relevant SIEM connector is enabled and syncing"
            ],
        }
    guidance, skills_used = await _guidance(ctx)
    payload, sensitive, note = _with_skills(ctx, pack)
    try:
        res = await gateway.generate(
            task=ctx.task_type,
            output_model=InvestigationReport,
            system=INVESTIGATION_SYSTEM,
            instructions=INVESTIGATION_INSTRUCTIONS + note + guidance,
            evidence=payload,
            sensitive=sensitive,
            run_id=ctx.run_id,
            step_seq=ctx.step_seq,
            effort="medium",
        )
    except gateway.LLMUnavailable as exc:
        raise ag.BlockedDependency(["llm"]) from exc
    except (gateway.LLMBudgetExceeded, gateway.LLMCallFailed) as exc:
        raise RuntimeError(str(exc)) from exc  # retried by the engine with backoff
    out = investigation_output(res, pack)
    out["skills_applied"] = skills_used
    return out


def investigation_output(res: gateway.GenerateResult, pack: ev.EvidencePack) -> dict[str, Any]:
    """Validate an InvestigationReport against its evidence pack (shared with Phase 4)."""
    notes: list[str] = []
    r = res.output
    r["findings"] = _check_findings(r["findings"], pack, notes)
    timeline = []
    for t in r["timeline"]:
        if t["evidence_id"] in pack.ids:
            timeline.append({**t, "alert_id": str(pack.ids[t["evidence_id"]])})
        else:
            notes.append(f"removed timeline entry citing unknown id {t['evidence_id']!r}")
    r["timeline"] = timeline
    for h in r["hypotheses"]:
        for k in ("supporting_evidence_ids", "contradicting_evidence_ids"):
            valid, invalid = ev.verify_citations(h[k], pack)
            if invalid:
                notes.append(f"removed unknown evidence ids {invalid} from a hypothesis")
            h[k] = valid
    observed = {t for i in pack.items for t in i["mitre_techniques"]}
    raw_suggested = r.pop("suggested_mitre_techniques")
    suggested = list(dict.fromkeys(t.strip().upper() for t in raw_suggested))
    bad = [t for t in raw_suggested if not MITRE_RE.match(t.strip().upper())]
    if bad:
        notes.append(f"removed malformed technique ids {bad}")
    suggested = [t for t in suggested if MITRE_RE.match(t)]
    r["mitre_techniques"] = {
        "observed": sorted(observed),  # reported by the source tools
        "ai_suggested": [t for t in suggested if t not in observed],  # model interpretation
    }
    return {
        "method": "ai",
        "ai_used": True,
        "assessment": r["assessment"],
        "verdict": r["verdict"],
        "verdict_rationale": r["verdict_rationale"],
        "confidence": r["confidence"],
        "summary": r["summary"],
        "report": r,
        "evidence": [
            {"label": f["label"], "description": f["statement"], "evidence_ids": f["evidence_ids"]}
            for f in r["findings"]
        ],
        "evidence_refs": _evidence_refs(pack),
        "evidence_counts": {
            "primary": len(pack.primary_ids),
            "related": len(pack.items) - len(pack.primary_ids),
        },
        "limitations": [
            "related alerts are matched by shared entities within +/- 24 h; raw events beyond "
            "alerts are not yet searched"
        ],
        "missing_evidence": r["missing_evidence"],
        "recommended_next_steps": r["recommended_next_steps"],
        "ai": {
            "invocation_id": str(res.invocation_id),
            "provider": res.provider_name,
            "model": res.model,
            "pseudonymized": res.pseudonymized,
            "entities_masked": res.entities_masked,
        },
        "validation": notes,
    }


async def threat_intel_handler(ctx: ag.StepContext) -> dict[str, Any]:
    """Deterministic IOC lookup of the run's entities against imported indicators (no AI)."""
    missing = ag.missing_dependencies(ctx.agent)
    if missing:
        raise ag.BlockedDependency(missing)
    from vexora.threat_intelligence.threat_intel.service import matches_for

    async with get_sessionmaker()() as db:
        pack = await ev.build(db, run_id=ctx.run_id, trigger=ctx.trigger, related_limit=0)
        ents = [e for i in pack.items for e in i["entities"]] or list(
            ctx.trigger.get("entities") or []
        )
        matches = await matches_for(db, ents)
    looked_up = sorted({f"{e['type']}={e['value']}" for e in ents})
    return {
        "method": "rule_based",
        "ai_used": False,
        "assessment": "known_malicious_indicators" if matches else "no_intelligence_match",
        "summary": (
            f"{len(matches)} indicator match(es) across "
            f"{len({m['source']['name'] for m in matches})} source(s)."
            if matches
            else f"No imported indicator matches the {len(looked_up)} entities checked."
        ),
        "evidence": [
            {
                "label": "correlated",
                "description": f"{m['indicator']['type']} {m['indicator']['value']} listed by "
                f"{m['source']['name']}"
                + (f" ({m['indicator']['threat']})" if m["indicator"]["threat"] else ""),
            }
            for m in matches[:20]
        ],
        "entities_checked": looked_up[:50],
        "limitations": [
            "Only exact matches against indicators imported from configured sources; "
            "absence of a match is not evidence of benign activity."
        ],
        "missing_evidence": [],
        "recommended_next_steps": (
            [
                "Review the source context of each matched indicator",
                "Search for other activity of the matched entities",
            ]
            if matches
            else []
        ),
    }


async def vulnerability_handler(ctx: ag.StepContext) -> dict[str, Any]:
    """Exposure of the run's hosts from imported vulnerability findings (no AI)."""
    missing = ag.missing_dependencies(ctx.agent)
    if missing:
        raise ag.BlockedDependency(missing)
    from vexora.threat_intelligence.vulnerabilities.service import exposure_for_hosts

    async with get_sessionmaker()() as db:
        pack = await ev.build(db, run_id=ctx.run_id, trigger=ctx.trigger, related_limit=0)
        ents = [e for i in pack.items for e in i["entities"]] or list(
            ctx.trigger.get("entities") or []
        )
        hosts = sorted(
            {e["value"] for e in ents if e.get("type") == "host"}
            | {i["asset"] for i in pack.items if i.get("asset")}
        )
        exposure = await exposure_for_hosts(db, hosts)
    urgent = [x for x in exposure if x["priority"] in ("urgent", "high")]
    return {
        "method": "rule_based",
        "ai_used": False,
        "assessment": "exposed"
        if urgent
        else ("findings_present" if exposure else "no_known_exposure"),
        "summary": (
            f"{len(exposure)} active finding(s) on {len({x['asset'] for x in exposure})} host(s); "
            f"{len(urgent)} urgent/high priority."
            if exposure
            else f"No active vulnerability finding for {len(hosts)} host(s) checked."
        ),
        "evidence": [
            {
                "label": "observed",
                "description": f"{x['asset']}: {x['cve']} in {x['package']} ({x['priority']}"
                + (", CISA KEV" if x["kev"] else "")
                + ")",
            }
            for x in exposure[:20]
        ],
        "hosts_checked": hosts,
        "limitations": [
            "Only findings imported from the SIEM vulnerability detector; hosts without an agent "
            "are not covered."
        ],
        "missing_evidence": [],
        "recommended_next_steps": (
            ["Patch or mitigate the urgent/high CVEs on the involved hosts first"] if urgent else []
        ),
    }


HANDLERS: dict[str, ag.Handler] = {
    "triage_analyst": triage_handler,
    "investigation_analyst": investigation_handler,
    "threat_intel_analyst": threat_intel_handler,
    "vulnerability_analyst": vulnerability_handler,
}
ag.HANDLERS.update(HANDLERS)  # single registry used by the engine
