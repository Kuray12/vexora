"""Vulnerability snapshot import (Wazuh vulnerability detector) and prioritisation."""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.db.base import utcnow
from vexora.integrations.connectors import common as cm
from vexora.integrations.connectors.base import ConnectorError
from vexora.integrations.connectors.models import Connector
from vexora.threat_intelligence.vulnerabilities.models import VulnerabilityFinding

SEVERITY = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "moderate": "medium",
    "low": "low",
    "negligible": "informational",
    "none": "informational",
}
SNAPSHOT_EVERY = timedelta(hours=6)
MAX_PAGES = 200  # x 500 = 100k findings per snapshot


def priority(*, kev: bool, epss: float | None, cvss: float | None) -> str:
    """Rule-based remediation priority (documented; not a vendor score).

    urgent: known exploited (CISA KEV) · high: EPSS ≥ 10 % or CVSS ≥ 9 ·
    medium: EPSS ≥ 1 % or CVSS ≥ 7 · low: everything else.
    """
    if kev:
        return "urgent"
    if (epss or 0) >= 0.10 or (cvss or 0) >= 9.0:
        return "high"
    if (epss or 0) >= 0.01 or (cvss or 0) >= 7.0:
        return "medium"
    return "low"


def normalize_wazuh(doc: dict[str, Any], ref: str) -> dict[str, Any] | None:
    v = doc.get("vulnerability") or {}
    cve = str(v.get("id") or "").upper()
    pkg = doc.get("package") or {}
    agent = doc.get("agent") or {}
    if not cve.startswith("CVE-") or not pkg.get("name"):
        return None
    sev = str(v.get("severity") or "").lower()
    score = v.get("score") or {}
    os_ = (doc.get("host") or {}).get("os") or {}
    return {
        "asset": str(agent.get("name") or agent.get("id") or "unknown")[:255],
        "agent_id": cm.s(agent.get("id"), 64),
        "os": cm.s(os_.get("full") or os_.get("name"), 255),
        "cve": cve[:32],
        "package_name": str(pkg["name"])[:255],
        "package_version": str(pkg.get("version") or "unknown")[:128],
        "package_type": cm.s(pkg.get("type"), 32),
        "severity": SEVERITY.get(sev, "informational"),
        "source_severity": cm.s(v.get("severity"), 32),
        "cvss_score": float(score["base"]) if isinstance(score.get("base"), int | float) else None,
        "cvss_version": cm.s(score.get("version"), 16),
        "description": cm.s(v.get("description"), 4000),
        "reference": cm.s(v.get("reference"), 4000),
        "published_at": cm.parse_iso(str(v.get("published_at") or "")),
        "detected_at": cm.parse_iso(str(v.get("detected_at") or "")),
        "source_ref": ref[:512],
        "raw": {
            "vulnerability": {
                k: v.get(k)
                for k in (
                    "id",
                    "severity",
                    "category",
                    "classification",
                    "enumeration",
                    "under_evaluation",
                )
            },
            "package": pkg,
        },
    }


async def snapshot_due(c: Connector) -> bool:
    last = (c.cursor or {}).get("vuln_snapshot_at")
    return not last or utcnow() - datetime.fromisoformat(last) >= SNAPSHOT_EVERY


async def import_snapshot(
    db: AsyncSession, c: Connector, adapter: Any, index: str
) -> dict[str, Any]:
    """Read the full vulnerability state, upsert findings, resolve the ones that disappeared."""
    started = utcnow()
    token: Any = None
    seen = pages = 0
    complete = False
    tiebreakers: list[str | None] = ["_id", "_doc", None]
    while pages < MAX_PAGES:
        hits, token = await cm.search_page(
            adapter,
            index=index,
            time_field="vulnerability.detected_at",
            tiebreakers=tiebreakers,
            since_ms=0,
            token=token,
            size=500,
        )
        pages += 1
        rows = [
            r
            for h in hits
            if (r := normalize_wazuh(h.get("_source") or {}, f"{h.get('_index')}/{h.get('_id')}"))
        ]
        if rows:
            dedup = {
                (r["asset"], r["cve"], r["package_name"], r["package_version"]): r for r in rows
            }
            stmt = insert(VulnerabilityFinding).values(
                [
                    {
                        "id": uuid.uuid4(),
                        "connector_id": c.id,
                        "first_seen": started,
                        "last_seen": started,
                        "status": "active",
                        **r,
                    }
                    for r in dedup.values()
                ]
            )
            ex = stmt.excluded
            await db.execute(
                stmt.on_conflict_do_update(
                    constraint="uq_vulnerability_findings_identity",
                    set_={
                        **{
                            k: getattr(ex, k)
                            for k in (
                                "severity",
                                "source_severity",
                                "cvss_score",
                                "cvss_version",
                                "description",
                                "reference",
                                "published_at",
                                "detected_at",
                                "agent_id",
                                "os",
                                "source_ref",
                                "raw",
                            )
                        },
                        "last_seen": ex.last_seen,
                        "status": "active",
                        "resolved_at": None,
                    },
                )
            )
            seen += len(dedup)
        await db.commit()
        if token is None:
            complete = True
            break
    resolved = 0
    if complete:  # only a full read may conclude that a finding disappeared
        res = await db.execute(
            update(VulnerabilityFinding)
            .where(
                VulnerabilityFinding.connector_id == c.id,
                VulnerabilityFinding.status == "active",
                VulnerabilityFinding.last_seen < started,
            )
            .values(status="resolved", resolved_at=started)
        )
        resolved = res.rowcount or 0
        await db.commit()
    return {"findings_seen": seen, "resolved": resolved, "complete": complete, "pages": pages}


async def maybe_import(db: AsyncSession, c: Connector, adapter: Any, cfg: Any) -> None:
    """Called after a successful Wazuh alert sync; failures are recorded, not raised."""
    if (
        c.vendor != "wazuh"
        or not getattr(cfg, "import_vulnerabilities", False)
        or not await snapshot_due(c)
    ):
        return
    cursor = dict(c.cursor or {})
    try:
        result = await import_snapshot(db, c, adapter, cfg.vulnerability_index)
        cursor.update(vuln_snapshot_at=utcnow().isoformat(), vuln_last=result, vuln_error=None)
    except ConnectorError as exc:
        msg = str(exc)
        if "403" in msg or "security_exception" in msg:
            msg = f"the account cannot read {cfg.vulnerability_index} (grant read on that index)"
        cursor.update(vuln_snapshot_at=utcnow().isoformat(), vuln_error=msg[:500])
    c.cursor = cursor


async def vuln_available(db: AsyncSession) -> bool:
    """Vulnerability data imported within the last 2 days."""
    from sqlalchemy import select

    return bool(
        await db.scalar(
            select(VulnerabilityFinding.id)
            .where(VulnerabilityFinding.last_seen >= utcnow() - timedelta(days=2))
            .limit(1)
        )
    )


async def exposure_for_hosts(
    db: AsyncSession, hosts: list[str], limit: int = 50
) -> list[dict[str, Any]]:
    """Active findings on these hosts, highest remediation priority first."""
    from sqlalchemy import func, select

    from vexora.threat_intelligence.threat_intel.models import CveIntel

    if not hosts:
        return []
    rows = (
        await db.execute(
            select(VulnerabilityFinding, CveIntel.kev, CveIntel.epss)
            .outerjoin(CveIntel, CveIntel.cve == VulnerabilityFinding.cve)
            .where(
                VulnerabilityFinding.status == "active",
                func.lower(VulnerabilityFinding.asset).in_([h.lower() for h in hosts]),
            )
        )
    ).all()
    out = [
        {
            "asset": f.asset,
            "cve": f.cve,
            "package": f"{f.package_name} {f.package_version}",
            "severity": f.severity,
            "cvss": f.cvss_score,
            "kev": bool(kev),
            "epss": epss,
            "priority": priority(kev=bool(kev), epss=epss, cvss=f.cvss_score),
        }
        for f, kev, epss in rows
    ]
    order = {"urgent": 0, "high": 1, "medium": 2, "low": 3}
    out.sort(key=lambda x: (order[x["priority"]], -(x["cvss"] or 0)))
    return out[:limit]
