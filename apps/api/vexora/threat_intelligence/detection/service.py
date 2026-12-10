"""Detection rule lifecycle: draft -> review -> approved (four-eyes) -> deprecated.

Approval records that a second person reviewed the rule. VEXORA never deploys a
rule to a SIEM; approved rules are exported and deployed by the customer.
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from typing import Any

from pydantic import BaseModel, ConfigDict
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.api.context import Actor
from vexora.api.errors import Conflict, PermissionDenied, ValidationFailed
from vexora.core.audit import service as audit
from vexora.db.base import utcnow
from vexora.threat_intelligence.detection import sigma
from vexora.threat_intelligence.detection.models import DetectionRule, DetectionRuleVersion

TRANSITIONS = {
    "submit": ({"draft"}, "review"),
    "approve": ({"review"}, "approved"),
    "reject": ({"review"}, "draft"),
    "deprecate": ({"draft", "review", "approved"}, "deprecated"),
    "reopen": ({"deprecated"}, "draft"),
}


def _apply_validation(rule: DetectionRule, content: str) -> sigma.Validation:
    v = sigma.validate(content)
    rule.content = content
    rule.validation = v.as_dict()
    m = v.meta
    rule.title = (m.get("title") or rule.title or "Untitled rule")[:300]
    rule.rule_uid = m.get("uid")
    rule.level = m.get("level")
    rule.logsource = m.get("logsource") or {}
    rule.techniques = m.get("techniques") or []
    rule.tactics = m.get("tactics") or []
    return v


def _version(
    db: AsyncSession, rule: DetectionRule, actor: Actor, action: str, note: str | None = None
) -> None:
    db.add(
        DetectionRuleVersion(
            id=uuid.uuid4(),
            rule_id=rule.id,
            version=rule.version,
            action=action,
            status=rule.status,
            content=rule.content,
            note=note,
            changed_by_id=actor.user_id,
        )
    )


def _audit(
    db: AsyncSession, actor: Actor, rule: DetectionRule, action: str, **details: Any
) -> None:
    audit.record(
        db,
        category="detection",
        action=f"detection_rule.{action}",
        actor=actor,
        resource_type="detection_rule",
        resource_id=rule.id,
        details={"title": rule.title, "version": rule.version, **details},
    )


async def create(
    db: AsyncSession,
    actor: Actor,
    content: str,
    *,
    origin: str = "manual",
    origin_alert_id: uuid.UUID | None = None,
    ai_invocation_id: uuid.UUID | None = None,
    ai_notes: dict[str, Any] | None = None,
) -> DetectionRule:
    rule = DetectionRule(
        id=uuid.uuid4(),
        status="draft",
        version=1,
        origin=origin,
        origin_alert_id=origin_alert_id,
        ai_invocation_id=ai_invocation_id,
        ai_notes=ai_notes,
        created_by_id=actor.user_id,
        updated_by_id=actor.user_id,
        title="",
    )
    _apply_validation(rule, content)
    db.add(rule)
    await db.flush()
    _version(db, rule, actor, "created")
    _audit(db, actor, rule, "create", origin=origin, valid=rule.validation["ok"])
    return rule


async def update(
    db: AsyncSession, actor: Actor, rule: DetectionRule, content: str
) -> DetectionRule:
    if rule.status == "deprecated":
        raise Conflict("Reopen the deprecated rule before editing it.")
    if content == rule.content:
        return rule
    previous = rule.status
    rule.version += 1
    _apply_validation(rule, content)
    # Any change invalidates a review or approval: it goes back to draft.
    rule.status = "draft"
    rule.enabled = False  # only approved rules run; a changed rule needs a new review
    rule.updated_by_id = actor.user_id
    rule.updated_at = utcnow()
    rule.last_backtest = None
    if previous != "draft":
        rule.reviewed_by_id, rule.reviewed_at = None, None
    _version(db, rule, actor, "edited", f"was {previous}" if previous != "draft" else None)
    _audit(db, actor, rule, "update", previous_status=previous, valid=rule.validation["ok"])
    return rule


async def transition(
    db: AsyncSession,
    actor: Actor,
    rule: DetectionRule,
    action: str,
    note: str | None,
    permissions: frozenset[str] | set[str],
) -> DetectionRule:
    if action not in TRANSITIONS:
        raise ValidationFailed(f"Unknown action '{action}'.")
    allowed_from, target = TRANSITIONS[action]
    self_approval = False
    if rule.status not in allowed_from:
        raise Conflict(f"Cannot {action} a rule in status '{rule.status}'.")
    if action in ("approve", "reject"):
        if "detection.approve" not in permissions:
            raise PermissionDenied("Reviewing rules requires detection.approve.")
        if rule.updated_by_id == actor.user_id:
            if action == "reject":
                raise PermissionDenied(
                    "Four-eyes rule: a rule cannot be reviewed by its last author."
                )
            if "detection.approve_own" not in permissions:
                raise PermissionDenied(
                    "Four-eyes rule: a rule cannot be reviewed by its last author. Ask another "
                    "reviewer, or use an account allowed to approve its own rules."
                )
            if len((note or "").strip()) < 10:
                raise ValidationFailed(
                    "Approving your own rule needs a justification (at least 10 characters)."
                )
            self_approval = True
        if action == "reject" and not (note and note.strip()):
            raise ValidationFailed("A rejection needs a note for the author.")
    elif "detection.manage" not in permissions:
        raise PermissionDenied("Changing rule status requires detection.manage.")
    if action in ("submit", "approve") and not rule.validation.get("ok"):
        raise Conflict("The rule has validation errors; fix them first.")
    if action in ("submit", "approve"):
        check_fixtures(rule)
    rule.status = target
    if target != "approved":
        rule.enabled = False
    if action in ("approve", "reject"):
        rule.reviewed_by_id, rule.reviewed_at = actor.user_id, utcnow()
        rule.review_note = (note or "").strip() or None
    rule.updated_at = utcnow()
    note_text = (note or "").strip() or None
    if self_approval:
        note_text = f"[self-approval] {note_text}"
        rule.review_note = note_text
    _version(db, rule, actor, action, note_text)
    _audit(
        db,
        actor,
        rule,
        "self_approve" if self_approval else action,
        note=(note_text or "")[:500] or None,
    )
    return rule


def check_fixtures(rule: DetectionRule) -> None:
    """Review gate: at least one event that must fire the rule, and every fixture passes."""
    from vexora.threat_intelligence.detection import evaluate

    tests = rule.tests or []
    if not any(t.get("expect") == "match" for t in tests):
        raise Conflict(
            "Add at least one fixture event that must fire the rule (and ideally a near-miss "
            "that must not) before review."
        )
    failed = [r["name"] for r in evaluate.run_tests(rule.content, tests) if not r["passed"]]
    if failed:
        raise Conflict(f"Fixtures failing: {', '.join(failed[:5])}.")


async def set_tests(
    db: AsyncSession, actor: Actor, rule: DetectionRule, tests: list[dict[str, Any]]
) -> DetectionRule:
    from vexora.threat_intelligence.detection import evaluate

    try:
        rule.tests = evaluate.validate_tests(tests)
    except ValueError as exc:
        raise ValidationFailed(str(exc)) from exc
    rule.updated_at = utcnow()
    _version(db, rule, actor, "fixtures", f"{len(rule.tests)} fixture(s)")
    _audit(db, actor, rule, "fixtures", count=len(rule.tests))
    return rule


_ID_LINE = re.compile(r"^id:\s*.+$", re.M)
_TITLE_LINE = re.compile(r"^title:\s*(.+)$", re.M)


async def copy(db: AsyncSession, actor: Actor, src: DetectionRule) -> DetectionRule:
    """New draft with a fresh Sigma id, 'Copy of' title and the same fixtures."""
    new_id = uuid.uuid4()
    content = _ID_LINE.sub(f"id: {new_id}", src.content, count=1)
    if not _ID_LINE.search(src.content):
        content = f"id: {new_id}\n" + content
    content = _TITLE_LINE.sub(
        lambda m: f"title: Copy of {m.group(1).strip()}"[:300], content, count=1
    )
    rule = await create(db, actor, content, origin=src.origin if src.origin != "ai" else "manual")
    rule.tests = list(src.tests or [])
    _version(db, rule, actor, "copied", f"from rule {src.id} v{src.version}")
    return rule


async def delete(db: AsyncSession, actor: Actor, rule: DetectionRule) -> None:
    if rule.enabled:
        raise Conflict("Disable the rule (stop it running) before deleting it.")
    _audit(
        db,
        actor,
        rule,
        "delete",
        status=rule.status,
        content_sha256=hashlib.sha256(rule.content.encode()).hexdigest(),
    )
    await db.delete(rule)


def export_bundle(rules: list[DetectionRule]) -> str:
    """Approved rules as one multi-document Sigma YAML file."""
    parts = []
    for r in rules:
        header = f"# VEXORA rule {r.id} v{r.version}"
        if r.reviewed_at:
            header += f", approved {r.reviewed_at:%Y-%m-%d}"
        parts.append(f"{header}\n{r.content.strip()}\n")
    return "---\n".join(parts)


# ----------------------------------------------------------------------------- AI drafting


class SigmaDraft(BaseModel):
    model_config = ConfigDict(extra="forbid")
    sigma_yaml: str
    rationale: str
    false_positives: list[str]
    limitations: list[str]


DRAFT_SYSTEM = (
    "You are a detection engineer. You write Sigma rules (https://sigmahq.io) that detect the "
    "behaviour shown in the evidence, not the specific incident: prefer behavioural field "
    "conditions over one-off values such as host names, user names or IP addresses, unless the "
    "value is itself the indicator. Use standard Sigma taxonomy field names and log sources. "
    "Tag ATT&CK techniques only when the evidence supports them. Never invent fields that the "
    "evidence does not show."
)
DRAFT_INSTRUCTIONS = (
    "Write one Sigma rule (YAML, single document) for the behaviour in this alert. Include "
    "title, id (a new UUIDv4), status: experimental, description, author: VEXORA AI draft, "
    "logsource, detection with condition, falsepositives, level and attack.* tags. In "
    "'rationale' explain which evidence fields the rule relies on. List realistic false "
    "positives and the rule's limitations."
)


def alert_evidence(alert: Any) -> dict[str, Any]:
    raw = json.dumps(alert.raw, default=str)[:12000]
    return {
        "title": alert.title,
        "rule_id": alert.rule_id,
        "rule_groups": alert.rule_groups,
        "source": f"{alert.source_vendor}/{alert.source_product}",
        "category": alert.category,
        "mitre_techniques": alert.mitre_techniques,
        "mitre_tactics": alert.mitre_tactics,
        "entities": alert.entities,
        "raw_event": raw,
    }


async def draft_from_alert(db: AsyncSession, actor: Actor, alert: Any) -> DetectionRule:
    from vexora.ai_intelligence.llm import gateway

    sensitive = [(e.get("type", "value"), e.get("value", "")) for e in alert.entities or []]
    if alert.asset:
        sensitive.append(("host", alert.asset))
    res = await gateway.generate(
        task="detection_draft",
        output_model=SigmaDraft,
        system=DRAFT_SYSTEM,
        instructions=DRAFT_INSTRUCTIONS,
        evidence=alert_evidence(alert),
        sensitive=[(t, v) for t, v in sensitive if v],
    )
    out = res.output
    content = out["sigma_yaml"].strip()
    if content.startswith("```"):
        content = content.strip("`").removeprefix("yaml").strip()
    return await create(
        db,
        actor,
        content,
        origin="ai",
        origin_alert_id=alert.id,
        ai_invocation_id=res.invocation_id,
        ai_notes={
            "rationale": out["rationale"][:4000],
            "false_positives": out["false_positives"][:20],
            "limitations": out["limitations"][:20],
            "provider": res.provider_name,
            "model": res.model,
            "pseudonymized": res.pseudonymized,
        },
    )


BACKTEST_MAX_HOURS = 24 * 7  # wildcard-heavy Sigma queries: keep the window small
