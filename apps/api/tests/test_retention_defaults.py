"""New installations start with the recommended retention periods."""

from __future__ import annotations

from vexora.core.settings.service import RETENTION_RECOMMENDED, RetentionSettings


def test_defaults_are_the_recommended_periods() -> None:
    r = RetentionSettings()
    assert r.audit_days == 365 and r.closed_alert_days == 180
    assert r.copilot_days == 90 and r.hunt_run_days == 90
    assert r.archive_to_storage is False and r.archive_days == 0
    # every recommended period is valid against the minimums
    RetentionSettings(**RETENTION_RECOMMENDED)


def test_zero_still_keeps_forever() -> None:
    assert RetentionSettings(audit_days=0, closed_alert_days=0).audit_days == 0
