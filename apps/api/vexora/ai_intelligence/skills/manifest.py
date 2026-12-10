"""Skill manifest: schema, static security review, canonical hash and Ed25519 signatures.

A skill is data, not code. Each step calls one tool from VEXORA's allowlist
(``skills/tools.py``); arguments are literals or ``{{ inputs.x }}`` /
``{{ steps.<id>.<path> }}`` references (pure lookups, no expressions). A step may
carry a ``when`` condition from a closed set. The skill can never do more than its
declared permissions, and the person running it must hold all of them.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from typing import Any, Literal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import BaseModel, ConfigDict, Field, field_validator

KEY_RE = r"^[a-z0-9][a-z0-9.\-]{2,99}$"
REF_RE = re.compile(r"\{\{\s*([a-zA-Z0-9_.\-]+)\s*\}\}")
MAX_STEPS = 12
INPUT_TYPES = ("indicator", "ip", "host", "user", "string", "integer")
# Code steps (sandbox.python) are accepted only from these sources: signed packages of a
# trusted publisher, or custom skills (which stay disabled until skills.manage enables them).
CODE_SOURCES = ("signed", "custom")


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class InputSpec(_Strict):
    type: Literal["indicator", "ip", "host", "user", "string", "integer"]
    label: str = Field(max_length=80)
    required: bool = True
    default: Any = None
    min: int | None = None
    max: int | None = None
    help: str | None = Field(default=None, max_length=300)


class When(_Strict):
    input: str | None = None
    kind_in: list[str] | None = None  # for indicator inputs: ip, domain, url, file_hash, email
    ai_available: bool | None = None
    step_ok: str | None = None


class Step(_Strict):
    id: str = Field(pattern=r"^[a-z][a-z0-9_]{0,39}$")
    tool: str = Field(max_length=60)
    title: str = Field(max_length=120)
    with_: dict[str, Any] = Field(default_factory=dict, alias="with")
    when: When | None = None
    optional: bool = False  # a failure does not fail the run

    model_config = ConfigDict(extra="forbid", populate_by_name=True)


class Manifest(_Strict):
    schema_version: Literal[1] = 1
    key: str = Field(pattern=KEY_RE)
    name: str = Field(min_length=3, max_length=200)
    version: str = Field(pattern=r"^\d+\.\d+\.\d+$")
    publisher: str = Field(min_length=2, max_length=120)
    description: str = Field(min_length=10, max_length=2000)
    inputs: dict[str, InputSpec]
    permissions: list[str] = Field(max_length=20)
    steps: list[Step] = Field(min_length=1, max_length=MAX_STEPS)
    output: dict[str, str] = Field(default_factory=dict)
    tags: list[str] = Field(default_factory=list, max_length=10)
    provenance: dict[str, Any] | None = None  # e.g. imported SKILL.md: licence, ignored files

    @field_validator("inputs")
    @classmethod
    def _inputs(cls, v: dict[str, InputSpec]) -> dict[str, InputSpec]:
        if not v or len(v) > 8:
            raise ValueError("a skill takes 1 to 8 inputs")
        for k in v:
            if not re.match(r"^[a-z][a-z0-9_]{0,39}$", k):
                raise ValueError(f"invalid input name '{k}'")
        return v


def canonical(manifest: dict[str, Any]) -> bytes:
    return json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha256(manifest: dict[str, Any]) -> str:
    return hashlib.sha256(canonical(manifest)).hexdigest()


def key_id(public_key_b64: str) -> str:
    return hashlib.sha256(base64.b64decode(public_key_b64)).hexdigest()[:32]


def load_public_key(public_key_b64: str) -> Ed25519PublicKey:
    raw = base64.b64decode(public_key_b64, validate=True)
    if len(raw) != 32:
        raise ValueError("an Ed25519 public key is 32 bytes (base64)")
    return Ed25519PublicKey.from_public_bytes(raw)


def verify(manifest: dict[str, Any], signature_b64: str, public_key_b64: str) -> bool:
    try:
        load_public_key(public_key_b64).verify(base64.b64decode(signature_b64), canonical(manifest))
        return True
    except (InvalidSignature, ValueError):
        return False


def uses_code(manifest: dict[str, Any]) -> bool:
    """Whether a manifest has a step that runs code in the sandbox runner."""
    from vexora.ai_intelligence.skills.tools import TOOLS

    return any(
        isinstance(s, dict) and s.get("tool") in TOOLS and TOOLS[s["tool"]].code
        for s in manifest.get("steps") or []
    )


def _refs(value: Any) -> list[str]:
    if isinstance(value, str):
        return REF_RE.findall(value)
    if isinstance(value, dict):
        return [r for v in value.values() for r in _refs(v)]
    if isinstance(value, list):
        return [r for v in value for r in _refs(v)]
    return []


def review(raw: dict[str, Any]) -> dict[str, Any]:
    """Static security review. Returns {ok, errors, warnings, summary}; never executes anything."""
    from vexora.ai_intelligence.skills.tools import TOOLS
    from vexora.core.rbac.registry import ALL_PERMISSION_CODES, PRIVILEGED_PERMISSION_CODES

    errors: list[str] = []
    warnings: list[str] = []
    try:
        m = Manifest.model_validate(raw)
    except Exception as exc:  # pydantic ValidationError
        return {"ok": False, "errors": [str(exc)[:2000]], "warnings": [], "summary": {}}
    seen: set[str] = set()
    needed: set[str] = set()
    uses_ai = False
    runs_code = False
    for s in m.steps:
        if s.id in seen:
            errors.append(f"duplicate step id '{s.id}'")
        tool = TOOLS.get(s.tool)
        if tool is None:
            errors.append(f"step '{s.id}': unknown tool '{s.tool}'")
            seen.add(s.id)
            continue
        needed.add(tool.permission)
        uses_ai = uses_ai or tool.ai
        if tool.ai and len(str(s.with_.get("instructions", ""))) > 21_000:
            errors.append(f"step '{s.id}': AI instructions longer than 20,000 characters")
        if tool.code:
            from vexora.ai_intelligence.skills import sandbox

            runs_code = True
            for e in sandbox.check_code(s.with_.get("code")):
                errors.append(f"step '{s.id}': {e}")
            t = s.with_.get("timeout", sandbox.DEFAULT_TIMEOUT)
            if not isinstance(t, int) or not 1 <= t <= sandbox.MAX_TIMEOUT:
                errors.append(f"step '{s.id}': timeout must be a number from 1 to 30")
        unknown_args = set(s.with_) - set(tool.args)
        if unknown_args:
            errors.append(f"step '{s.id}': unknown argument(s) {sorted(unknown_args)} for {s.tool}")
        for ref in _refs(s.with_):
            head, _, rest = ref.partition(".")
            if head == "inputs":
                if rest.split(".")[0] not in m.inputs:
                    errors.append(f"step '{s.id}': unknown input '{rest}'")
            elif head == "steps":
                if rest.split(".")[0] not in seen:
                    errors.append(f"step '{s.id}': '{ref}' refers to a later or unknown step")
            else:
                errors.append(f"step '{s.id}': reference '{ref}' must start with inputs. or steps.")
        if s.when:
            if s.when.input and s.when.input not in m.inputs:
                errors.append(f"step '{s.id}': condition on unknown input '{s.when.input}'")
            if s.when.step_ok and s.when.step_ok not in seen:
                errors.append(f"step '{s.id}': condition on unknown step '{s.when.step_ok}'")
        seen.add(s.id)
    for name, ref in m.output.items():
        for r in REF_RE.findall(ref) or [ref]:
            head, _, rest = r.partition(".")
            if head != "steps" or rest.split(".")[0] not in seen:
                errors.append(f"output '{name}': must reference a step (steps.<id>...)")
    declared = set(m.permissions)
    unknown = declared - ALL_PERMISSION_CODES
    if unknown:
        errors.append(f"unknown permissions {sorted(unknown)}")
    missing = needed - declared
    if missing:
        errors.append(f"tools need permissions not declared: {sorted(missing)}")
    extra = declared - needed - {"skills.execute"}
    if extra:
        warnings.append(f"declared permissions no tool uses (removed at runtime): {sorted(extra)}")
    privileged = sorted(declared & PRIVILEGED_PERMISSION_CODES)
    if privileged:
        errors.append(f"skills may not request privileged permissions: {privileged}")
    prov = m.provenance or {}
    if prov.get("format") == "SKILL.md":
        warnings.append(
            "Imported SKILL.md: its text is passed to the AI model as task instructions. It is "
            "untrusted content; read it for anything you do not want the model to say or "
            "recommend. The model only writes an analysis: it cannot run commands or call tools."
        )
        warnings.append(f"Licence stated by the skill: {prov.get('license', 'not stated')}")
        if prov.get("ignored_files"):
            warnings.append(
                f"Not used and never executed: {', '.join(prov['ignored_files'][:10])}"
                + (" …" if len(prov["ignored_files"]) > 10 else "")
            )
        if prov.get("instructions_truncated"):
            warnings.append("Instructions were truncated to 20,000 characters.")
        if prov.get("front_matter_ignored"):
            ignored = ", ".join(prov["front_matter_ignored"])
            warnings.append(f"Front matter not applicable in VEXORA (ignored): {ignored}")
    if runs_code:
        warnings.append(
            "Runs code in the sandbox: the code of its sandbox.python step(s) is executed by "
            "the separate sandbox runner (no network, read-only file system, CPU/memory/time "
            "limits), never by VEXORA itself. Read the code before accepting. Code skills "
            "install only from a trusted publisher's signed package or as custom skills, and "
            "they need the sandbox runner (otherwise the step fails)."
        )
    if uses_ai:
        warnings.append(
            "uses the configured AI provider (one billed call per AI step; evidence is "
            "pseudonymised when the provider is set to)"
        )
    return {
        "ok": not errors,
        "errors": errors,
        "warnings": warnings,
        "summary": {
            "tools": sorted({s.tool for s in m.steps}),
            "permissions": sorted(needed),
            "uses_ai": uses_ai,
            "data_leaves_vexora": "only to the configured AI provider" if uses_ai else "no",
            "siem_queries": any(TOOLS[s.tool].siem for s in m.steps if s.tool in TOOLS),
            "runs_code": runs_code,
            "steps": len(m.steps),
        },
    }
