"""Investigation risk score: an explainable 0-100 number with its factors.

Not machine learning and not a verdict. It starts from the strongest linked alert (its ingest
pre-score, or its severity), adds spread (several alerts, several assets, ATT&CK techniques),
the criticality of the assets involved (asset inventory), the latest AI assessment, and
finally the analyst's verdict, which overrides everything: a confirmed true positive is at
least 85, a false positive or benign conclusion at most 10.
Every step is returned as a factor so the analyst sees why the number is what it is.
"""

from __future__ import annotations

from typing import Any

SEVERITY_BASE = {"critical": 70, "high": 55, "medium": 35, "low": 20, "informational": 5}
AI_POINTS = {
    "likely_compromise": {"high": 20, "medium": 14, "low": 8},
    "suspicious_activity": {"high": 10, "medium": 7, "low": 4},
    "benign_activity": {"high": -25, "medium": -15, "low": -8},
    "inconclusive": {"high": 0, "medium": 0, "low": 0},
}
AI_LABEL = {
    "likely_compromise": "AI: likely compromise",
    "suspicious_activity": "AI: suspicious activity",
    "benign_activity": "AI: benign activity",
    "inconclusive": "AI: inconclusive",
}


def band(score: int) -> str:
    return (
        "critical" if score >= 80 else "high" if score >= 60 else "medium" if score >= 35 else "low"
    )


CRITICALITY_POINTS = {"critical": 10, "high": 5}


def score(
    *,
    severity: str,
    verdict: str | None,
    alerts: list[Any],
    analysis: dict[str, Any] | None,
    asset_criticality: dict[str, str] | None = None,
) -> dict[str, Any]:
    factors: list[dict[str, Any]] = []
    if alerts:
        best = max(
            alerts,
            key=lambda a: (
                a.prescore if a.prescore is not None else SEVERITY_BASE.get(a.severity, 30)
            ),
        )
        if best.prescore is not None:
            base = int(best.prescore)
            factors.append(
                {"label": f"Strongest alert pre-score ({best.title[:60]})", "points": base}
            )
        else:
            base = SEVERITY_BASE.get(best.severity, 30)
            factors.append({"label": f"Highest alert severity: {best.severity}", "points": base})
    else:
        base = SEVERITY_BASE.get(severity, 30)
        factors.append({"label": f"Investigation severity: {severity}", "points": base})
    total = base
    if len(alerts) >= 3:
        pts = 5 if len(alerts) < 10 else 10
        factors.append({"label": f"{len(alerts)} linked alerts", "points": pts})
        total += pts
    assets = {a.asset for a in alerts if a.asset}
    if len(assets) >= 2:
        pts = 5 if len(assets) < 5 else 10
        factors.append({"label": f"Spread across {len(assets)} assets", "points": pts})
        total += pts
    # Business context from the asset inventory: the most critical asset involved.
    # (A strongest alert pre-score may already carry part of this; the case-level bump is
    # smaller so the two together stay proportionate.)
    crit = asset_criticality or {}
    top = next((c for c in ("critical", "high") if c in crit.values()), None)
    if top:
        name = next(h for h, c in crit.items() if c == top)
        pts = CRITICALITY_POINTS[top]
        factors.append({"label": f"Involves a {top} asset ({name})", "points": pts})
        total += pts
    techniques = {t for a in alerts for t in (a.mitre_techniques or [])}
    if len(techniques) >= 3:
        factors.append({"label": f"{len(techniques)} ATT&CK techniques observed", "points": 5})
        total += 5
    if analysis and analysis.get("assessment") in AI_POINTS:
        conf = str(
            analysis.get("confidence") or (analysis.get("report") or {}).get("confidence") or "low"
        )
        pts = AI_POINTS[analysis["assessment"]].get(conf, 0)
        if pts:
            factors.append(
                {"label": f"{AI_LABEL[analysis['assessment']]} ({conf} confidence)", "points": pts}
            )
            total += pts
    total = max(0, min(100, total))
    if verdict == "true_positive" and total < 85:
        factors.append(
            {"label": "Analyst verdict: true positive (minimum 85)", "points": 85 - total}
        )
        total = 85
    elif verdict in ("false_positive", "benign") and total > 10:
        factors.append(
            {
                "label": f"Analyst verdict: {verdict.replace('_', ' ')} (maximum 10)",
                "points": 10 - total,
            }
        )
        total = 10
    return {"score": total, "band": band(total), "factors": factors}
