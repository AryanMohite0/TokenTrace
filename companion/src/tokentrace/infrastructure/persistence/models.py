"""SQLAlchemy 2 ORM models for TokenTrace Companion Phase 2."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    """Declarative base for TokenTrace SQLite schema."""


class BrowserObservation(Base):
    __tablename__ = "browser_observations"

    event_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    schema_version: Mapped[str] = mapped_column(String(16), nullable=False)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    ingested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    producer_component: Mapped[str] = mapped_column(String(64), nullable=False)
    producer_version: Mapped[str] = mapped_column(String(32), nullable=False)
    source_origin: Mapped[str] = mapped_column(String(512), nullable=False)
    destination_origin: Mapped[str] = mapped_column(String(512), nullable=False)
    request_method: Mapped[str] = mapped_column(String(16), nullable=False)
    candidate_source: Mapped[str] = mapped_column(String(32), nullable=False)
    candidate_kind: Mapped[str] = mapped_column(String(32), nullable=False)
    candidate_label: Mapped[str] = mapped_column(String(64), nullable=False)
    match_type: Mapped[str] = mapped_column(String(64), nullable=False)

    __table_args__ = (
        Index("ix_browser_observations_occurred_at", "occurred_at"),
        Index("ix_browser_observations_ingested_at", "ingested_at"),
        Index("ix_browser_observations_source_origin", "source_origin"),
        Index("ix_browser_observations_occurred_at_event_id", "occurred_at", "event_id"),
    )


class PairingSession(Base):
    __tablename__ = "pairing_sessions"

    session_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    extension_id: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    token_digest: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class CompanionMetadata(Base):
    __tablename__ = "companion_metadata"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(String(256), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class ZeekRun(Base):
    __tablename__ = "zeek_runs"

    run_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    zeek_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    image_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    capture_interface: Mapped[str] = mapped_column(String(32), nullable=False)
    capture_mode: Mapped[str] = mapped_column(String(32), nullable=False)
    capture_scope: Mapped[str] = mapped_column(String(64), nullable=False)
    log_directory: Mapped[str] = mapped_column(String(512), nullable=False)
    container_name: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    stopped_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    packet_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    drop_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    observations_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    skipped_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    error_code: Mapped[str | None] = mapped_column(String(64), nullable=True)


class NetworkObservation(Base):
    __tablename__ = "network_observations"

    event_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    run_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("zeek_runs.run_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    schema_version: Mapped[str] = mapped_column(String(16), nullable=False)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    zeek_uid: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    ingested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    source_ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
    source_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    destination_ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
    destination_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    protocol: Mapped[str | None] = mapped_column(String(32), nullable=True)
    service: Mapped[str | None] = mapped_column(String(32), nullable=True)
    capture_scope: Mapped[str] = mapped_column(String(64), nullable=False)
    sanitized_payload: Mapped[str] = mapped_column(Text, nullable=False)

    __table_args__ = (
        Index("ix_network_observations_occurred_at", "occurred_at"),
        Index("ix_network_observations_ingested_at", "ingested_at"),
        Index("ix_network_observations_occurred_at_event_id", "occurred_at", "event_id"),
    )


class ZeekLogCheckpoint(Base):
    __tablename__ = "zeek_log_checkpoints"

    run_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("zeek_runs.run_id", ondelete="CASCADE"),
        primary_key=True,
    )
    log_name: Mapped[str] = mapped_column(String(64), primary_key=True)
    file_signature: Mapped[str] = mapped_column(String(64), nullable=False)
    byte_offset: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    records_parsed: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    records_skipped: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class ExposureCorrelation(Base):
    __tablename__ = "exposure_correlations"

    correlation_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    browser_event_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("browser_observations.event_id", ondelete="CASCADE"),
        nullable=False,
        unique=True,
    )
    zeek_run_id: Mapped[str | None] = mapped_column(
        String(64),
        ForeignKey("zeek_runs.run_id", ondelete="SET NULL"),
        nullable=True,
    )
    schema_version: Mapped[str] = mapped_column(String(16), nullable=False)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    outcome: Mapped[str] = mapped_column(String(64), nullable=False)
    capture_scope: Mapped[str] = mapped_column(String(64), nullable=False)
    rule_version: Mapped[str] = mapped_column(String(32), nullable=False)
    time_window_seconds: Mapped[int] = mapped_column(Integer, nullable=False)
    evidence_status: Mapped[str] = mapped_column(String(32), nullable=False, default="active")
    candidates_truncated: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    matched_signals: Mapped[str] = mapped_column(Text, nullable=False)
    unavailable_fields: Mapped[str] = mapped_column(Text, nullable=False)
    contradictions: Mapped[str] = mapped_column(Text, nullable=False)
    candidate_run_ids: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    candidate_zeek_uids: Mapped[str] = mapped_column(Text, nullable=False)
    candidate_network_event_ids: Mapped[str] = mapped_column(Text, nullable=False)
    candidate_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    evaluated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (
        Index("ix_exposure_correlations_outcome", "outcome"),
        Index("ix_exposure_correlations_capture_scope", "capture_scope"),
        Index("ix_exposure_correlations_zeek_run_id", "zeek_run_id"),
        Index("ix_exposure_correlations_evaluated_at", "evaluated_at"),
        Index("ix_exposure_correlations_evidence_status", "evidence_status"),
    )


class ExposureCorrelationCandidate(Base):
    __tablename__ = "exposure_correlation_candidates"

    candidate_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    correlation_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("exposure_correlations.correlation_id", ondelete="CASCADE"),
        nullable=False,
    )
    zeek_run_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("zeek_runs.run_id", ondelete="CASCADE"),
        nullable=False,
    )
    network_observation_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("network_observations.event_id", ondelete="CASCADE"),
        nullable=False,
    )
    zeek_uid: Mapped[str | None] = mapped_column(String(64), nullable=True)
    capture_scope: Mapped[str] = mapped_column(String(64), nullable=False)
    matched_signals: Mapped[str] = mapped_column(Text, nullable=False)

    __table_args__ = (
        Index("ix_ecc_correlation_id", "correlation_id"),
        Index("ix_ecc_zeek_run_id", "zeek_run_id"),
        Index("ix_ecc_network_obs_id", "network_observation_id"),
        UniqueConstraint("correlation_id", "network_observation_id", name="uq_ecc_corr_net"),
    )


class AiAnalysisRecord(Base):
    __tablename__ = "ai_analyses"

    analysis_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    browser_event_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("browser_observations.event_id", ondelete="CASCADE"),
        nullable=False,
    )
    correlation_id: Mapped[str | None] = mapped_column(
        String(36),
        ForeignKey("exposure_correlations.correlation_id", ondelete="SET NULL"),
        nullable=True,
    )
    schema_version: Mapped[str] = mapped_column(String(16), nullable=False)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    model_name: Mapped[str] = mapped_column(String(64), nullable=False)
    preview_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    deterministic_outcome: Mapped[str] = mapped_column(String(64), nullable=False)
    evidence_assessment: Mapped[str] = mapped_column(String(64), nullable=False)
    provider_status: Mapped[str] = mapped_column(String(32), nullable=False)
    consent_granted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    generated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    cited_evidence_ids: Mapped[str] = mapped_column(Text, nullable=False)
    sanitized_payload: Mapped[str] = mapped_column(Text, nullable=False)

    __table_args__ = (
        Index("ix_ai_analyses_browser_event_id", "browser_event_id"),
        Index("ix_ai_analyses_generated_at", "generated_at"),
        Index("ix_ai_analyses_correlation_id", "correlation_id"),
    )

