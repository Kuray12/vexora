"""Import public Agent Skills (SKILL.md) as VEXORA *instruction skills*.

A SKILL.md is text for an AI agent: YAML front matter (name, description, license, ...)
and markdown instructions, sometimes with reference files and scripts. VEXORA turns it
into a declarative skill:

1. evidence steps: read-only tools the administrator picks at import, fed the subject;
2. an analysis step: the AI model follows the SKILL.md instructions over that evidence.

The model cannot call tools or take actions, and **scripts in the package are never
executed** (they are listed as ignored). The imported text is untrusted: it is shown in
the review and the skill stays disabled until someone with ``skills.manage`` enables it.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import io
import re
import zipfile
from dataclasses import dataclass, field
from typing import Any

import yaml

MAX_MD_BYTES = 200_000
MAX_ZIP_BYTES = 2_000_000
MAX_ZIP_MEMBERS = 100
MAX_INSTRUCTIONS = 20_000
EVIDENCE_TOOLS = {
    "ti.lookup": ("Threat intelligence match", {"value": "{{ inputs.subject }}"}, None),
    "ti.ip_reputation": (
        "IP reputation",
        {"ip": "{{ inputs.subject }}"},
        {"input": "subject", "kind_in": ["ip"]},
    ),
    "alerts.search": (
        "Related alerts (7 days)",
        {"value": "{{ inputs.subject }}", "hours": 168, "limit": 25},
        None,
    ),
    "entity.profile": ("History in VEXORA", {"value": "{{ inputs.subject }}"}, None),
    "vulns.asset": ("Vulnerabilities on the host", {"host": "{{ inputs.subject }}"}, None),
    "siem.find_value": (
        "Search connected SIEMs (24 h)",
        {"value": "{{ inputs.subject }}", "hours": 24},
        None,
    ),
}
DEFAULT_TOOLS = ["ti.lookup", "alerts.search", "entity.profile"]


class SkillMdError(ValueError):
    pass


@dataclass
class Parsed:
    front: dict[str, Any]
    body: str
    references: dict[str, str] = field(default_factory=dict)
    ignored: list[str] = field(default_factory=list)
    sha256: str = ""
    license_text: str | None = None


def _split(text: str) -> tuple[dict[str, Any], str]:
    m = re.match(r"^﻿?---\s*\n(.*?)\n---\s*\n?(.*)$", text, re.S)
    if not m:
        raise SkillMdError("SKILL.md must start with YAML front matter between --- lines")
    try:
        front = yaml.safe_load(m.group(1)) or {}
    except yaml.YAMLError as exc:
        raise SkillMdError(f"front matter is not valid YAML: {str(exc)[:200]}") from exc
    if not isinstance(front, dict):
        raise SkillMdError("front matter must be a mapping")
    return front, m.group(2).strip()


def parse(*, text: str | None = None, zip_b64: str | None = None) -> Parsed:
    if text is not None:
        raw = text.encode()
        if len(raw) > MAX_MD_BYTES:
            raise SkillMdError(f"SKILL.md is larger than {MAX_MD_BYTES // 1000} KB")
        front, body = _split(text)
        return Parsed(front, body, sha256=hashlib.sha256(raw).hexdigest())
    if not zip_b64:
        raise SkillMdError("provide a SKILL.md file or a .zip containing one")
    try:
        data = base64.b64decode(zip_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise SkillMdError("the archive is not valid base64") from exc
    if len(data) > MAX_ZIP_BYTES:
        raise SkillMdError(f"the archive is larger than {MAX_ZIP_BYTES // 1_000_000} MB")
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise SkillMdError("not a valid .zip archive") from exc
    names = [i for i in z.infolist() if not i.is_dir()]
    if len(names) > MAX_ZIP_MEMBERS:
        raise SkillMdError(f"the archive has more than {MAX_ZIP_MEMBERS} files")
    skill = [i for i in names if i.filename.split("/")[-1].upper() == "SKILL.MD"]
    if len(skill) != 1:
        raise SkillMdError("the archive must contain exactly one SKILL.md")
    root = skill[0].filename[: -len("SKILL.md")]
    md_total = 0
    refs: dict[str, str] = {}
    ignored: list[str] = []
    text_md = ""
    license_text: str | None = None
    for info in names:
        name = info.filename
        if info.file_size > MAX_MD_BYTES:  # never inflate large members
            ignored.append(f"{name} (too large)")
            continue
        if not name.lower().endswith((".md", ".markdown", ".txt")):
            ignored.append(name)  # scripts, binaries, assets: never executed or used
            continue
        content = z.read(info).decode("utf-8", errors="replace")
        if name.split("/")[-1].upper().startswith(("LICENSE", "LICENCE")):
            license_text = content[:20_000]  # shown to the reviewer, never sent to the model
            continue
        md_total += len(content.encode())
        if md_total > MAX_MD_BYTES:
            raise SkillMdError(f"markdown content exceeds {MAX_MD_BYTES // 1000} KB")
        if info is skill[0]:
            text_md = content
        else:
            refs[name[len(root) :] if name.startswith(root) else name] = content
    front, body = _split(text_md)
    return Parsed(
        front, body, refs, sorted(ignored), hashlib.sha256(data).hexdigest(), license_text
    )


def _slug(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")[:60] or "skill"


def to_manifest(p: Parsed, tools: list[str]) -> dict[str, Any]:
    name = str(p.front.get("name") or "").strip()
    desc = str(p.front.get("description") or "").strip()
    if not name or not desc:
        raise SkillMdError("front matter needs 'name' and 'description'")
    unknown = [t for t in tools if t not in EVIDENCE_TOOLS]
    if unknown:
        raise SkillMdError(f"unknown evidence tools {unknown}")
    meta = p.front.get("metadata") if isinstance(p.front.get("metadata"), dict) else {}
    version = str(meta.get("version") or p.front.get("version") or "1.0.0")
    if not re.match(r"^\d+\.\d+\.\d+$", version):
        version = "1.0.0"
    instructions = p.body
    for ref, content in p.references.items():
        instructions += f"\n\n--- reference: {ref} ---\n{content}"
    truncated = len(instructions) > MAX_INSTRUCTIONS
    instructions = instructions[:MAX_INSTRUCTIONS]
    steps: list[dict[str, Any]] = []
    for t in tools:
        title, args, when = EVIDENCE_TOOLS[t]
        step: dict[str, Any] = {
            "id": t.replace(".", "_"),
            "tool": t,
            "title": title,
            "with": args,
            "optional": True,
        }
        if when:
            step["when"] = when
        steps.append(step)
    from vexora.ai_intelligence.skills.tools import TOOLS

    steps.append(
        {
            "id": "analysis",
            "tool": "ai.summarize",
            "title": "AI analysis following the imported skill",
            "with": {
                "instructions": (
                    "Apply the following imported skill to the subject and the evidence. "
                    "You can only write an analysis: you cannot run commands, call tools or "
                    "take actions, so describe any action as a recommendation. If the skill "
                    "asks for its own output format, put that content into the required fields.\n\n"
                    "<imported_skill>\n" + instructions + "\n</imported_skill>"
                ),
                "evidence": {
                    "subject": "{{ inputs.subject }}",
                    **{s["id"]: "{{ steps." + s["id"] + " }}" for s in steps},
                },
            },
        }
    )
    return {
        "schema_version": 1,
        "key": f"md.{_slug(name)}",
        "name": name[:200],
        "version": version,
        "publisher": str(meta.get("author") or p.front.get("author") or "Imported SKILL.md")[:120],
        "description": desc[:2000] if len(desc) >= 10 else f"{desc} (imported SKILL.md)",
        "inputs": {
            "subject": {
                "type": "string",
                "label": "Subject",
                "help": "Indicator, host, account or a question for this skill",
            }
        },
        "permissions": sorted({TOOLS[t].permission for t in tools} | {"ai.execute"}),
        "steps": steps,
        "output": {**{s["id"]: f"steps.{s['id']}" for s in steps}},
        "tags": ["skill-md"],
        "provenance": {
            "format": "SKILL.md",
            "license": str(p.front.get("license") or "not stated")[:200],
            "license_text": p.license_text,
            "sha256": p.sha256,
            "ignored_files": p.ignored[:50],
            "references": sorted(p.references)[:50],
            "instructions_truncated": truncated,
            "front_matter_ignored": sorted(
                k
                for k in p.front
                if k not in ("name", "description", "license", "metadata", "version", "author")
            ),
        },
    }
