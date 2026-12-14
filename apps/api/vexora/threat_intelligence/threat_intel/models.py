"""Threat intelligence data: indicators from TI sources and CVE intelligence."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from vexora.db.base import Base, UUIDPrimaryKey, utcnow

INDICATOR_TYPES = ("ip", "domain", "url", "file_hash", "email")


class Indicator(UUIDPrimaryKey, Base):
    """One indicator as published by one source (kept per source, never merged)."""

    __tablename__ = "ti_indicators"
    __table_args__ = (
        UniqueConstraint("connector_id", "type", "key", name="uq_ti_indicators_source_value"),
        Index("ix_ti_indicators_match", "type", "key"),
        Index("ix_ti_indicators_last_seen", "last_seen"),
        Index("ix_ti_indicators_source_ref", "connector_id", "source_ref"),
    )

    connector_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("connectors.id", ondelete="CASCADE"), nullable=False
    )
    type: Mapped[str] = mapped_column(String(16), nullable=False)
    key: Mapped[str] = mapped_column(String(1024), nullable=False)  # normalised for matching
    value: Mapped[str] = mapped_column(String(2048), nullable=False)
    threat: Mapped[str | None] = mapped_column(String(300))  # malware family / threat type / pulse
    tags: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    confidence: Mapped[int | None] = mapped_column(Integer)  # 0-100 as published
    tlp: Mapped[str | None] = mapped_column(String(32))
    description: Mapped[str | None] = mapped_column(Text)
    source_ref: Mapped[str | None] = mapped_column(String(512))
    first_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    imported_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), default=utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), default=utcnow
    )


class CveIntel(Base):
    """Public vulnerability intelligence per CVE (CISA KEV, FIRST EPSS)."""

    __tablename__ = "cve_intel"

    cve: Mapped[str] = mapped_column(String(32), primary_key=True)
    kev: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    kev_date_added: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    kev_due_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    kev_ransomware: Mapped[str | None] = mapped_column(String(32))  # "Known" / "Unknown"
    kev_name: Mapped[str | None] = mapped_column(String(500))
    kev_vendor_product: Mapped[str | None] = mapped_column(String(300))
    kev_required_action: Mapped[str | None] = mapped_column(Text)
    epss: Mapped[float | None] = mapped_column(Float)
    epss_percentile: Mapped[float | None] = mapped_column(Float)
    epss_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # NVD (NIST) record
    nvd_cvss_score: Mapped[float | None] = mapped_column(Float)
    nvd_cvss_version: Mapped[str | None] = mapped_column(String(8))
    nvd_cvss_vector: Mapped[str | None] = mapped_column(String(200))
    nvd_severity: Mapped[str | None] = mapped_column(String(16))
    nvd_cwe: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb")
    )
    nvd_description: Mapped[str | None] = mapped_column(Text)
    nvd_status: Mapped[str | None] = mapped_column(String(32))
    nvd_published: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    nvd_last_modified: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    nvd_references: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb")
    )
    nvd_fetched_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), default=utcnow
    )
    extra: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)


class IpReputation(Base):
    """Latest reputation check of a public IP (e.g. AbuseIPDB). One row per IP per source."""

    __tablename__ = "ip_reputation"

    connector_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("connectors.id", ondelete="CASCADE"), primary_key=True
    )
    ip: Mapped[str] = mapped_column(String(64), primary_key=True)
    score: Mapped[int | None] = mapped_column(Integer)  # abuse confidence 0-100 as published
    total_reports: Mapped[int | None] = mapped_column(Integer)
    country: Mapped[str | None] = mapped_column(String(8))
    isp: Mapped[str | None] = mapped_column(String(255))
    usage_type: Mapped[str | None] = mapped_column(String(128))
    domain: Mapped[str | None] = mapped_column(String(255))
    whitelisted: Mapped[bool | None] = mapped_column(Boolean)
    last_reported_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class VirusTotalReport(Base):
    """Latest VirusTotal lookup of an observable seen in alerts. One row per value per source."""

    __tablename__ = "vt_reports"
    __table_args__ = (Index("ix_vt_reports_lookup", "type", "key"),)

    connector_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("connectors.id", ondelete="CASCADE"), primary_key=True
    )
    type: Mapped[str] = mapped_column(String(16), primary_key=True)  # ip|domain|url|file_hash
    key: Mapped[str] = mapped_column(String(1024), primary_key=True)  # normalised entity key
    value: Mapped[str] = mapped_column(String(2048), nullable=False)
    found: Mapped[bool] = mapped_column(Boolean, nullable=False)  # False: unknown to VirusTotal
    malicious: Mapped[int | None] = mapped_column(Integer)  # engines, last analysis
    suspicious: Mapped[int | None] = mapped_column(Integer)
    harmless: Mapped[int | None] = mapped_column(Integer)
    undetected: Mapped[int | None] = mapped_column(Integer)
    reputation: Mapped[int | None] = mapped_column(Integer)  # community score
    label: Mapped[str | None] = mapped_column(String(255))  # suggested threat label (files)
    tags: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    country: Mapped[str | None] = mapped_column(String(8))
    owner: Mapped[str | None] = mapped_column(String(255))  # AS owner / registrar / file name
    last_analysis_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


ACTOR_KINDS = ("intrusion_set", "threat_actor", "campaign", "malware")


class ThreatActor(UUIDPrimaryKey, Base):
    """Adversary context as published by one source (OpenCTI): never merged across sources."""

    __tablename__ = "ti_actors"
    __table_args__ = (
        UniqueConstraint("connector_id", "source_ref", name="uq_ti_actors_source_ref"),
        Index("ix_ti_actors_kind_name", "kind", "name"),
    )

    connector_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("connectors.id", ondelete="CASCADE"), nullable=False
    )
    source_ref: Mapped[str] = mapped_column(String(128), nullable=False)  # STIX standard_id
    kind: Mapped[str] = mapped_column(String(16), nullable=False)
    name: Mapped[str] = mapped_column(String(300), nullable=False)
    aliases: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    description: Mapped[str | None] = mapped_column(Text)
    first_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    confidence: Mapped[int | None] = mapped_column(Integer)
    labels: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    tlp: Mapped[str | None] = mapped_column(String(32))
    external_refs: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False, default=list)
    attrs: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    source_updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    imported_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), default=utcnow
    )


class ActorRelation(Base):
    """Technique used (ATT&CK) or sector/country/region targeted, per actor, per the source."""

    __tablename__ = "ti_actor_relations"

    connector_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("connectors.id", ondelete="CASCADE"), primary_key=True
    )
    actor_ref: Mapped[str] = mapped_column(String(128), primary_key=True)
    rel: Mapped[str] = mapped_column(String(16), primary_key=True)  # uses | targets
    target_kind: Mapped[str] = mapped_column(String(16), primary_key=True)  # technique|sector|...
    value: Mapped[str] = mapped_column(String(300), primary_key=True)  # T1059.004 / sector name
    source_ref: Mapped[str | None] = mapped_column(String(128))  # relationship standard id
    updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    __table_args__ = (Index("ix_ti_actor_relations_value", "target_kind", "value"),)


class IndicatorActor(Base):
    """'indicates' relationship from an indicator to an actor/campaign/malware (by STIX ids)."""

    __tablename__ = "ti_indicator_actors"

    connector_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("connectors.id", ondelete="CASCADE"), primary_key=True
    )
    indicator_ref: Mapped[str] = mapped_column(String(128), primary_key=True)
    actor_ref: Mapped[str] = mapped_column(String(128), primary_key=True)

    __table_args__ = (Index("ix_ti_indicator_actors_actor", "connector_id", "actor_ref"),)


class AttackTechnique(Base):
    """MITRE ATT&CK technique catalogue (names and tactics), from the TI source."""

    __tablename__ = "attack_techniques"

    technique_id: Mapped[str] = mapped_column(String(16), primary_key=True)  # T1059 / T1059.004
    name: Mapped[str] = mapped_column(String(300), nullable=False)
    tactics: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), default=utcnow
    )
