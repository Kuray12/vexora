"""Investigation risk score: explainable factors, AI influence, analyst verdict overrides."""

from __future__ import annotations

from types import SimpleNamespace

from vexora.soc_operations.investigations import risk


def _a(sev: str, pre: int | None, asset: str, tech: list[str] | None = None) -> SimpleNamespace:
    return SimpleNamespace(
        title=f"alert {asset}", severity=sev, prescore=pre, asset=asset, mitre_techniques=tech or []
    )


def test_score_factors_and_overrides() -> None:
    alerts = [
        _a("high", 62, "web01", ["T1110"]),
        _a("medium", None, "web02", ["T1078"]),
        _a("low", 20, "web01", ["T1059"]),
    ]
    r = risk.score(severity="high", verdict=None, alerts=alerts, analysis=None)
    # 62 (strongest pre-score) + 5 (3 alerts) + 5 (2 assets) + 5 (3 techniques)
    assert r["score"] == 77 and r["band"] == "high"
    assert [f["points"] for f in r["factors"]] == [62, 5, 5, 5]
    ai = {"assessment": "likely_compromise", "report": {"confidence": "high"}}
    assert risk.score(severity="high", verdict=None, alerts=alerts, analysis=ai)["score"] == 97
    benign = {"assessment": "benign_activity", "confidence": "medium"}
    assert risk.score(severity="high", verdict=None, alerts=alerts, analysis=benign)["score"] == 62
    fp = risk.score(severity="high", verdict="false_positive", alerts=alerts, analysis=ai)
    assert fp["score"] == 10 and fp["band"] == "low" and "maximum 10" in fp["factors"][-1]["label"]
    tp = risk.score(severity="low", verdict="true_positive", alerts=[], analysis=None)
    assert tp["score"] == 85 and tp["factors"][0]["points"] == 20
    no_pre = risk.score(
        severity="low", verdict=None, alerts=[_a("critical", None, "db1")], analysis=None
    )
    assert no_pre["score"] == 70 and "severity: critical" in no_pre["factors"][0]["label"]
