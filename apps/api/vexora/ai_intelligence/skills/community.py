"""Curated community SKILL.md catalogue (bundled, pinned, licence-checked).

Each entry was read and selected by VEXORA: defensive, analysis-only, usable by any model
provider (no dependency on scripts or a specific agent runtime). Files are pinned to an
upstream commit and verified against their SHA-256 when loaded.
"""

from __future__ import annotations

import hashlib
import json
from functools import lru_cache
from pathlib import Path
from typing import Any

from vexora.ai_intelligence.skills import skillmd

DIR = Path(__file__).parent / "community"
ROLE_LABEL = {
    "soc_l1": "SOC L1",
    "soc_l2": "SOC L2",
    "soc_l3": "SOC L3 / IR",
    "threat_hunter": "Threat hunter",
    "malware_analyst": "Malware analyst",
    "threat_intel": "Threat intelligence",
    "reporting": "Reporting",
    "detection": "Detection engineering",
}


@lru_cache(maxsize=1)
def catalog() -> list[dict[str, Any]]:
    data = json.loads((DIR / "catalog.json").read_text(encoding="utf-8"))
    out = []
    for e in data["skills"]:
        text = (DIR / e["file"]).read_text(encoding="utf-8")
        if hashlib.sha256(text.encode()).hexdigest() != e["sha256"]:
            raise RuntimeError(f"community skill {e['id']} does not match its pinned checksum")
        parsed = skillmd.parse(text=text)
        out.append({**e, "key": f"community.{e['id']}", "front": parsed.front, "text": text})
    return out


def entry(key: str) -> dict[str, Any] | None:
    return next((e for e in catalog() if e["key"] == key), None)


def license_text(e: dict[str, Any]) -> str | None:
    p = DIR / e["license_file"]
    return p.read_text(encoding="utf-8", errors="replace")[:20_000] if p.exists() else None


def manifest(e: dict[str, Any]) -> dict[str, Any]:
    parsed = skillmd.parse(text=e["text"])
    parsed.license_text = license_text(e)
    m = skillmd.to_manifest(parsed, e["evidence_tools"])
    m["key"] = e["key"]
    vexora = e["repo"].startswith("Clarus-IT/")
    m["publisher"] = "VEXORA (Clarus-IT)" if vexora else f"{e['repo']} (community)"
    m["tags"] = ["vexora" if vexora else "community", *e["roles"]][:10]
    m["provenance"] |= {
        "license": e["license"],
        "source_url": e["url"],
        "repo": e["repo"],
        "commit": e["commit"],
        "curated_by": "VEXORA",
        "roles": e["roles"],
        "categories": e["categories"],
        "default_agents": [*e["agents"], *(f"copilot.{a}" for a in e.get("copilot_agents") or [])],
        "category": e.get("category"),
    }
    return m


SEED_KEY = "skills_seeded"


async def seed_defaults(db: Any) -> dict[str, int]:
    """Install the curated skills and assign them to the SOC agents, once per skill.

    Runs at every upgrade (``vexora import-sigma-library``). A skill is handled only the first
    time it appears in the catalogue: later changes by an administrator (disable, uninstall,
    re-assign) are never overwritten. Skills already installed by hand keep their settings
    and only gain the per-agent assignment.
    """
    from sqlalchemy import select

    from vexora.ai_intelligence.skills import service
    from vexora.ai_intelligence.skills.models import Skill
    from vexora.api.context import Actor
    from vexora.core.settings.models import SystemSetting
    from vexora.db.base import utcnow

    row = await db.get(SystemSetting, SEED_KEY)
    done = set(row.value if row else [])
    out = {"installed": 0, "assigned": 0, "skipped": 0}
    for e in catalog():
        if not e.get("default", True):
            continue  # optional skills: offered in the Marketplace, enabled by an admin
        if e["key"] in done:
            out["skipped"] += 1
            continue
        tags = [f"copilot.{a}" for a in e.get("copilot_agents") or []]
        s = await db.scalar(select(Skill).where(Skill.skill_key == e["key"]))
        if s is None:
            s = await service.install(
                db, Actor.system("default skills"), manifest(e), source="community"
            )
            s.agents = list(dict.fromkeys([*e["agents"], *tags]))  # per agent, not shared
            out["installed"] += 1
        else:
            s.agents = list(dict.fromkeys([*(s.agents or []), *tags]))
            out["assigned"] += 1
        done.add(e["key"])
    value = sorted(done)
    if row is None:
        db.add(SystemSetting(key=SEED_KEY, value=value))
    else:
        row.value, row.updated_at = value, utcnow()
    await db.commit()
    return out
