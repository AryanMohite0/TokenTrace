"""SQLite repositories for browser observations, pairing sessions, and retention metadata."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from uuid import uuid4

from sqlalchemy import delete, func, select, update
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session

from tokentrace.domain.events.ai_analysis import AiAnalysisCompletedEvent
from tokentrace.domain.events.browser_exposure import BrowserExposureEvent
from tokentrace.domain.events.correlation import ExposureCorrelationEvent
from tokentrace.domain.events.network_observation import NetworkObservationEvent
from tokentrace.infrastructure.persistence.models import (
    AiAnalysisRecord,
    BrowserObservation,
    CompanionMetadata,
    ExposureCorrelation,
    ExposureCorrelationCandidate,
    NetworkObservation,
    PairingSession,
    ZeekLogCheckpoint,
    ZeekRun,
)


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


class BrowserObservationRepository:
    """Transactional data access for sanitized browser exposure observations."""

    @staticmethod
    def insert_if_absent(session: Session, event: BrowserExposureEvent, ingested_at: datetime) -> bool:
        """Insert observation if event_id is unseen; returns True if newly inserted, False if duplicate."""
        stmt = (
            sqlite_insert(BrowserObservation)
            .values(
                event_id=str(event.event_id),
                schema_version=event.schema_version,
                event_type=event.event_type,
                occurred_at=_ensure_utc(event.occurred_at),
                ingested_at=_ensure_utc(ingested_at),
                producer_component=event.producer.component,
                producer_version=event.producer.version,
                source_origin=event.payload.source_origin,
                destination_origin=event.payload.destination_origin,
                request_method=event.payload.request_method,
                candidate_source=event.payload.candidate_source,
                candidate_kind=event.payload.candidate_kind,
                candidate_label=event.payload.candidate_label,
                match_type=event.payload.match_type,
            )
            .on_conflict_do_nothing(index_elements=["event_id"])
        )
        result = session.execute(stmt)
        return (result.rowcount or 0) > 0

    @staticmethod
    def get_by_event_id(session: Session, event_id: str) -> BrowserObservation | None:
        return session.get(BrowserObservation, event_id)

    @staticmethod
    def count(session: Session) -> int:
        return int(session.scalar(select(func.count()).select_from(BrowserObservation)) or 0)

    @staticmethod
    def count_expired(session: Session, cutoff_utc: datetime) -> int:
        cutoff = _ensure_utc(cutoff_utc)
        return int(
            session.scalar(
                select(func.count())
                .select_from(BrowserObservation)
                .where(BrowserObservation.ingested_at < cutoff)
            )
            or 0
        )

    @staticmethod
    def list_recent(
        session: Session,
        *,
        source_origin: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[BrowserObservation]:
        stmt = select(BrowserObservation).order_by(
            BrowserObservation.ingested_at.desc(),
            BrowserObservation.event_id.asc(),
        )
        if source_origin:
            stmt = stmt.where(BrowserObservation.source_origin == source_origin)
        stmt = stmt.limit(max(1, min(limit, 200))).offset(max(0, offset))
        return list(session.scalars(stmt).all())

    @staticmethod
    def prune_expired(session: Session, cutoff_utc: datetime) -> int:
        cutoff = _ensure_utc(cutoff_utc)
        result = session.execute(
            delete(BrowserObservation).where(BrowserObservation.ingested_at < cutoff)
        )
        return int(result.rowcount or 0)


class PairingSessionRepository:
    """Data access for hashed companion session tokens (never stores raw bearer tokens)."""

    @staticmethod
    def create_session(
        session: Session,
        *,
        session_id: str,
        extension_id: str,
        token_digest: str,
        created_at: datetime,
        expires_at: datetime,
    ) -> PairingSession:
        record = PairingSession(
            session_id=session_id,
            extension_id=extension_id,
            token_digest=token_digest,
            created_at=_ensure_utc(created_at),
            expires_at=_ensure_utc(expires_at),
            revoked_at=None,
        )
        session.add(record)
        return record

    @staticmethod
    def get_active_by_digest(
        session: Session,
        *,
        token_digest: str,
        extension_id: str,
        now_utc: datetime,
    ) -> PairingSession | None:
        now = _ensure_utc(now_utc)
        stmt = select(PairingSession).where(
            PairingSession.token_digest == token_digest,
            PairingSession.extension_id == extension_id,
            PairingSession.revoked_at.is_(None),
            PairingSession.expires_at > now,
        )
        return session.scalar(stmt)

    @staticmethod
    def revoke_session(session: Session, session_id: str, revoked_at: datetime) -> bool:
        result = session.execute(
            update(PairingSession)
            .where(
                PairingSession.session_id == session_id,
                PairingSession.revoked_at.is_(None),
            )
            .values(revoked_at=_ensure_utc(revoked_at))
        )
        return (result.rowcount or 0) > 0

    @staticmethod
    def count_active(session: Session, *, extension_id: str, now_utc: datetime) -> int:
        now = _ensure_utc(now_utc)
        return int(
            session.scalar(
                select(func.count())
                .select_from(PairingSession)
                .where(
                    PairingSession.extension_id == extension_id,
                    PairingSession.revoked_at.is_(None),
                    PairingSession.expires_at > now,
                )
            )
            or 0
        )


class MetadataRepository:
    """Structured metadata bookkeeping for retention maintenance."""

    @staticmethod
    def upsert(session: Session, key: str, value: str, updated_at: datetime) -> None:
        stmt = (
            sqlite_insert(CompanionMetadata)
            .values(key=key, value=value, updated_at=_ensure_utc(updated_at))
            .on_conflict_do_update(
                index_elements=["key"],
                set_={"value": value, "updated_at": _ensure_utc(updated_at)},
            )
        )
        session.execute(stmt)

    @staticmethod
    def get(session: Session, key: str) -> CompanionMetadata | None:
        return session.get(CompanionMetadata, key)


class ZeekRunRepository:
    """Lifecycle persistence for namespaced TokenTrace Zeek capture runs."""

    @staticmethod
    def create_run(session: Session, run: ZeekRun) -> ZeekRun:
        session.add(run)
        return run

    @staticmethod
    def get_by_id(session: Session, run_id: str) -> ZeekRun | None:
        return session.get(ZeekRun, run_id)

    @staticmethod
    def get_latest(session: Session) -> ZeekRun | None:
        return session.scalar(select(ZeekRun).order_by(ZeekRun.created_at.desc()).limit(1))

    @staticmethod
    def get_active(session: Session) -> ZeekRun | None:
        stmt = (
            select(ZeekRun)
            .where(ZeekRun.status.in_(("QUEUED", "STARTING", "RUNNING", "STOPPING")))
            .order_by(ZeekRun.created_at.desc())
            .limit(1)
        )
        return session.scalar(stmt)

    @staticmethod
    def list_runs(session: Session, *, limit: int = 20, offset: int = 0) -> list[ZeekRun]:
        stmt = (
            select(ZeekRun)
            .order_by(ZeekRun.created_at.desc())
            .limit(max(1, min(limit, 100)))
            .offset(max(0, offset))
        )
        return list(session.scalars(stmt).all())

    @staticmethod
    def count(session: Session) -> int:
        return int(session.scalar(select(func.count()).select_from(ZeekRun)) or 0)

    @staticmethod
    def prune_completed(session: Session, cutoff_utc: datetime) -> int:
        cutoff = _ensure_utc(cutoff_utc)
        stmt = delete(ZeekRun).where(
            ZeekRun.status.in_(("STOPPED", "FAILED", "DEGRADED")),
            ZeekRun.created_at < cutoff,
        )
        result = session.execute(stmt)
        return int(result.rowcount or 0)


class AiAnalysisRepository:
    """Transactional data access for sanitized opt-in Gemini analyses."""

    @staticmethod
    def insert_analysis(session: Session, event: AiAnalysisCompletedEvent) -> AiAnalysisRecord:
        payload_json = event.model_dump_json()
        row = AiAnalysisRecord(
            analysis_id=str(event.analysis_id),
            browser_event_id=str(event.browser_event_id),
            correlation_id=str(event.correlation_id) if event.correlation_id is not None else None,
            schema_version=event.schema_version,
            event_type=event.event_type,
            model_name=event.model_name,
            preview_digest=event.preview_digest,
            deterministic_outcome=event.deterministic_outcome,
            evidence_assessment=event.interpretation.evidence_assessment,
            provider_status=event.provider_status,
            consent_granted_at=_ensure_utc(event.consent_granted_at),
            generated_at=_ensure_utc(event.generated_at),
            cited_evidence_ids=json.dumps(event.interpretation.cited_evidence_ids),
            sanitized_payload=payload_json,
        )
        session.add(row)
        session.flush()
        return row

    @staticmethod
    def get_by_analysis_id(session: Session, analysis_id: str) -> AiAnalysisRecord | None:
        return session.get(AiAnalysisRecord, analysis_id)

    @staticmethod
    def list_analyses(
        session: Session,
        *,
        browser_event_id: str | None = None,
        limit: int = 25,
        offset: int = 0,
    ) -> list[AiAnalysisRecord]:
        stmt = select(AiAnalysisRecord).order_by(
            AiAnalysisRecord.generated_at.desc(),
            AiAnalysisRecord.analysis_id.asc(),
        )
        if browser_event_id:
            stmt = stmt.where(AiAnalysisRecord.browser_event_id == browser_event_id)
        stmt = stmt.limit(max(1, min(limit, 100))).offset(max(0, offset))
        return list(session.scalars(stmt).all())

    @staticmethod
    def count(session: Session, *, browser_event_id: str | None = None) -> int:
        stmt = select(func.count()).select_from(AiAnalysisRecord)
        if browser_event_id:
            stmt = stmt.where(AiAnalysisRecord.browser_event_id == browser_event_id)
        return int(session.scalar(stmt) or 0)

    @staticmethod
    def prune_expired(session: Session, cutoff_utc: datetime) -> int:
        cutoff = _ensure_utc(cutoff_utc)
        result = session.execute(
            delete(AiAnalysisRecord).where(AiAnalysisRecord.generated_at < cutoff)
        )
        return int(result.rowcount or 0)


class NetworkObservationRepository:
    """Idempotent persistence and querying for sanitized network observations."""

    @staticmethod
    def insert_if_absent(session: Session, event: NetworkObservationEvent, ingested_at: datetime) -> bool:
        payload = event.payload
        payload_dict = payload.model_dump(mode="json")
        zeek_uid = getattr(payload, "zeek_uid", None)
        source_ip = getattr(payload, "source_ip", None)
        source_port = getattr(payload, "source_port", None)
        destination_ip = getattr(payload, "destination_ip", None)
        destination_port = getattr(payload, "destination_port", None)
        hostname = getattr(payload, "hostname", None) or getattr(payload, "server_name", None) or getattr(payload, "query_name", None)
        protocol = getattr(payload, "protocol", None)
        if protocol is None:
            if event.event_type == "network.http.observed":
                protocol = "http"
            elif event.event_type == "network.tls.observed":
                protocol = "tls"
            elif event.event_type == "network.dns.observed":
                protocol = "dns"
        service = getattr(payload, "service", None)

        stmt = (
            sqlite_insert(NetworkObservation)
            .values(
                event_id=str(event.event_id),
                run_id=event.zeek_run_id,
                schema_version=event.schema_version,
                event_type=event.event_type,
                zeek_uid=zeek_uid,
                occurred_at=_ensure_utc(event.occurred_at),
                ingested_at=_ensure_utc(ingested_at),
                source_ip=source_ip,
                source_port=source_port,
                destination_ip=destination_ip,
                destination_port=destination_port,
                hostname=hostname,
                protocol=protocol,
                service=service,
                capture_scope=event.capture_scope,
                sanitized_payload=json.dumps(payload_dict, separators=(",", ":")),
            )
            .on_conflict_do_nothing(index_elements=["event_id"])
        )
        result = session.execute(stmt)
        return (result.rowcount or 0) > 0

    @staticmethod
    def count(session: Session, *, run_id: str | None = None) -> int:
        stmt = select(func.count()).select_from(NetworkObservation)
        if run_id:
            stmt = stmt.where(NetworkObservation.run_id == run_id)
        return int(session.scalar(stmt) or 0)

    @staticmethod
    def count_expired(session: Session, cutoff_utc: datetime) -> int:
        cutoff = _ensure_utc(cutoff_utc)
        return int(
            session.scalar(
                select(func.count())
                .select_from(NetworkObservation)
                .where(NetworkObservation.ingested_at < cutoff)
            )
            or 0
        )

    @staticmethod
    def list_recent(
        session: Session,
        *,
        run_id: str | None = None,
        event_type: str | None = None,
        hostname: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[NetworkObservation]:
        stmt = select(NetworkObservation).order_by(
            NetworkObservation.occurred_at.desc(),
            NetworkObservation.event_id.asc(),
        )
        if run_id:
            stmt = stmt.where(NetworkObservation.run_id == run_id)
        if event_type:
            stmt = stmt.where(NetworkObservation.event_type == event_type)
        if hostname:
            stmt = stmt.where(NetworkObservation.hostname == hostname)
        stmt = stmt.limit(max(1, min(limit, 200))).offset(max(0, offset))
        return list(session.scalars(stmt).all())

    @staticmethod
    def prune_expired(session: Session, cutoff_utc: datetime) -> int:
        cutoff = _ensure_utc(cutoff_utc)
        result = session.execute(
            delete(NetworkObservation).where(NetworkObservation.ingested_at < cutoff)
        )
        return int(result.rowcount or 0)


class ZeekCheckpointRepository:
    """Durable file checkpoints updated atomically in the same transaction as observations."""

    @staticmethod
    def get(session: Session, run_id: str, log_name: str) -> ZeekLogCheckpoint | None:
        return session.get(ZeekLogCheckpoint, (run_id, log_name))

    @staticmethod
    def list_for_run(session: Session, run_id: str) -> list[ZeekLogCheckpoint]:
        stmt = select(ZeekLogCheckpoint).where(ZeekLogCheckpoint.run_id == run_id)
        return list(session.scalars(stmt).all())

    @staticmethod
    def upsert(
        session: Session,
        *,
        run_id: str,
        log_name: str,
        file_signature: str,
        byte_offset: int,
        records_parsed: int,
        records_skipped: int,
        updated_at: datetime,
    ) -> None:
        stmt = (
            sqlite_insert(ZeekLogCheckpoint)
            .values(
                run_id=run_id,
                log_name=log_name,
                file_signature=file_signature,
                byte_offset=byte_offset,
                records_parsed=records_parsed,
                records_skipped=records_skipped,
                updated_at=_ensure_utc(updated_at),
            )
            .on_conflict_do_update(
                index_elements=["run_id", "log_name"],
                set_={
                    "file_signature": file_signature,
                    "byte_offset": byte_offset,
                    "records_parsed": records_parsed,
                    "records_skipped": records_skipped,
                    "updated_at": _ensure_utc(updated_at),
                },
            )
        )
        session.execute(stmt)


class ExposureCorrelationRepository:
    """Idempotent persistence and querying for deterministic exposure correlations."""

    @staticmethod
    def upsert_correlation(
        session: Session,
        event: ExposureCorrelationEvent,
        *,
        candidate_links: list[dict[str, object]] | None = None,
    ) -> ExposureCorrelation:
        provenance = event.provenance
        evaluated_at = _ensure_utc(event.evaluated_at)
        matched_signals_json = json.dumps(provenance.matched_signals, separators=(",", ":"))
        unavailable_fields_json = json.dumps(provenance.unavailable_fields, separators=(",", ":"))
        contradictions_json = json.dumps(provenance.contradictions, separators=(",", ":"))
        candidate_run_ids_json = json.dumps(provenance.candidate_run_ids, separators=(",", ":"))
        candidate_uids_json = json.dumps(provenance.candidate_zeek_uids, separators=(",", ":"))
        candidate_net_ids_json = json.dumps(
            [str(item) for item in provenance.candidate_network_event_ids],
            separators=(",", ":"),
        )

        stmt = (
            sqlite_insert(ExposureCorrelation)
            .values(
                correlation_id=str(event.correlation_id),
                browser_event_id=str(event.browser_event_id),
                zeek_run_id=event.zeek_run_id,
                schema_version=event.schema_version,
                event_type=event.event_type,
                outcome=event.outcome.value,
                capture_scope=event.capture_scope,
                rule_version=provenance.rule_version,
                time_window_seconds=provenance.time_window_seconds,
                evidence_status=provenance.evidence_status,
                candidates_truncated=provenance.candidates_truncated,
                matched_signals=matched_signals_json,
                unavailable_fields=unavailable_fields_json,
                contradictions=contradictions_json,
                candidate_run_ids=candidate_run_ids_json,
                candidate_zeek_uids=candidate_uids_json,
                candidate_network_event_ids=candidate_net_ids_json,
                candidate_count=provenance.candidate_count,
                explanation=provenance.explanation,
                evaluated_at=evaluated_at,
            )
            .on_conflict_do_update(
                index_elements=["browser_event_id"],
                set_={
                    "zeek_run_id": event.zeek_run_id,
                    "outcome": event.outcome.value,
                    "capture_scope": event.capture_scope,
                    "rule_version": provenance.rule_version,
                    "time_window_seconds": provenance.time_window_seconds,
                    "evidence_status": provenance.evidence_status,
                    "candidates_truncated": provenance.candidates_truncated,
                    "matched_signals": matched_signals_json,
                    "unavailable_fields": unavailable_fields_json,
                    "contradictions": contradictions_json,
                    "candidate_run_ids": candidate_run_ids_json,
                    "candidate_zeek_uids": candidate_uids_json,
                    "candidate_network_event_ids": candidate_net_ids_json,
                    "candidate_count": provenance.candidate_count,
                    "explanation": provenance.explanation,
                    "evaluated_at": evaluated_at,
                },
            )
        )
        session.execute(stmt)
        row = ExposureCorrelationRepository.get_by_browser_event_id(
            session, str(event.browser_event_id)
        )
        assert row is not None

        session.execute(
            delete(ExposureCorrelationCandidate).where(
                ExposureCorrelationCandidate.correlation_id == row.correlation_id
            )
        )
        if candidate_links:
            seen_obs_ids: set[str] = set()
            for link in candidate_links:
                net_id = str(link["network_observation_id"])
                if net_id in seen_obs_ids:
                    continue
                seen_obs_ids.add(net_id)
                session.add(
                    ExposureCorrelationCandidate(
                        candidate_id=str(uuid4()),
                        correlation_id=row.correlation_id,
                        zeek_run_id=str(link["zeek_run_id"]),
                        network_observation_id=net_id,
                        zeek_uid=str(link["zeek_uid"]) if link.get("zeek_uid") is not None else None,
                        capture_scope=str(link["capture_scope"]),
                        matched_signals=json.dumps(
                            list(link.get("matched_signals") or []), separators=(",", ":")
                        ),
                    )
                )
        return row

    @staticmethod
    def list_candidates_for_correlations(
        session: Session,
        correlation_ids: list[str],
    ) -> dict[str, list[ExposureCorrelationCandidate]]:
        if not correlation_ids:
            return {}
        stmt = (
            select(ExposureCorrelationCandidate)
            .where(ExposureCorrelationCandidate.correlation_id.in_(correlation_ids))
            .order_by(ExposureCorrelationCandidate.candidate_id.asc())
        )
        grouped: dict[str, list[ExposureCorrelationCandidate]] = {}
        for item in session.scalars(stmt).all():
            grouped.setdefault(item.correlation_id, []).append(item)
        return grouped

    @staticmethod
    def get_by_browser_event_id(session: Session, browser_event_id: str) -> ExposureCorrelation | None:
        stmt = select(ExposureCorrelation).where(
            ExposureCorrelation.browser_event_id == browser_event_id
        )
        return session.scalar(stmt)

    @staticmethod
    def _apply_filters(
        stmt,
        *,
        outcome: str | None = None,
        capture_scope: str | None = None,
        zeek_run_id: str | None = None,
        evidence_status: str | None = None,
    ):
        if outcome:
            stmt = stmt.where(ExposureCorrelation.outcome == outcome)
        if capture_scope:
            stmt = stmt.where(ExposureCorrelation.capture_scope == capture_scope)
        if zeek_run_id:
            stmt = stmt.where(
                (ExposureCorrelation.zeek_run_id == zeek_run_id)
                | (
                    ExposureCorrelation.correlation_id.in_(
                        select(ExposureCorrelationCandidate.correlation_id).where(
                            ExposureCorrelationCandidate.zeek_run_id == zeek_run_id
                        )
                    )
                )
            )
        if evidence_status:
            stmt = stmt.where(ExposureCorrelation.evidence_status == evidence_status)
        return stmt

    @staticmethod
    def list_correlations(
        session: Session,
        *,
        outcome: str | None = None,
        capture_scope: str | None = None,
        zeek_run_id: str | None = None,
        evidence_status: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[ExposureCorrelation]:
        stmt = select(ExposureCorrelation).order_by(
            ExposureCorrelation.evaluated_at.desc(),
            ExposureCorrelation.correlation_id.asc(),
        )
        stmt = ExposureCorrelationRepository._apply_filters(
            stmt,
            outcome=outcome,
            capture_scope=capture_scope,
            zeek_run_id=zeek_run_id,
            evidence_status=evidence_status,
        )
        stmt = stmt.limit(max(1, min(limit, 200))).offset(max(0, offset))
        return list(session.scalars(stmt).all())

    @staticmethod
    def count(
        session: Session,
        *,
        outcome: str | None = None,
        capture_scope: str | None = None,
        zeek_run_id: str | None = None,
        evidence_status: str | None = None,
    ) -> int:
        stmt = select(func.count()).select_from(ExposureCorrelation)
        stmt = ExposureCorrelationRepository._apply_filters(
            stmt,
            outcome=outcome,
            capture_scope=capture_scope,
            zeek_run_id=zeek_run_id,
            evidence_status=evidence_status,
        )
        return int(session.scalar(stmt) or 0)

    @staticmethod
    def count_by_outcome(
        session: Session,
        *,
        capture_scope: str | None = None,
        zeek_run_id: str | None = None,
        evidence_status: str | None = None,
    ) -> dict[str, int]:
        stmt = select(ExposureCorrelation.outcome, func.count()).group_by(ExposureCorrelation.outcome)
        stmt = ExposureCorrelationRepository._apply_filters(
            stmt,
            capture_scope=capture_scope,
            zeek_run_id=zeek_run_id,
            evidence_status=evidence_status,
        )
        rows = session.execute(stmt).all()
        return {str(outcome): int(cnt) for outcome, cnt in rows}

    @staticmethod
    def reconcile_expired_sources(session: Session) -> int:
        """Idempotently invalidate any correlation whose candidate links no longer exist."""
        # Find correlations with candidate_count > 0 or candidate_network_event_ids != '[]'
        # that now have fewer/zero live ExposureCorrelationCandidate rows than expected.
        live_corr_ids = select(ExposureCorrelationCandidate.correlation_id).distinct()
        stmt = (
            update(ExposureCorrelation)
            .where(
                ExposureCorrelation.candidate_count > 0,
                ~ExposureCorrelation.correlation_id.in_(live_corr_ids),
            )
            .values(
                outcome="network_telemetry_unavailable",
                evidence_status="source_expired",
                zeek_run_id=None,
                candidate_count=0,
                candidates_truncated=False,
                candidate_run_ids="[]",
                candidate_zeek_uids="[]",
                candidate_network_event_ids="[]",
                unavailable_fields='["expired_network_observations"]',
                explanation="Supporting Zeek network observations were deleted or expired by retention policy.",
            )
        )
        result = session.execute(stmt)
        return int(result.rowcount or 0)


class AiAnalysisRepository:
    """Transactional data access for sanitized opt-in Gemini analyses."""

    @staticmethod
    def insert_analysis(session: Session, event: AiAnalysisCompletedEvent) -> AiAnalysisRecord:
        payload_json = event.model_dump_json()
        row = AiAnalysisRecord(
            analysis_id=str(event.analysis_id),
            browser_event_id=str(event.browser_event_id),
            correlation_id=str(event.correlation_id) if event.correlation_id is not None else None,
            schema_version=event.schema_version,
            event_type=event.event_type,
            model_name=event.model_name,
            preview_digest=event.preview_digest,
            deterministic_outcome=event.deterministic_outcome,
            evidence_assessment=event.interpretation.evidence_assessment,
            provider_status=event.provider_status,
            consent_granted_at=_ensure_utc(event.consent_granted_at),
            generated_at=_ensure_utc(event.generated_at),
            cited_evidence_ids=json.dumps(event.interpretation.cited_evidence_ids),
            sanitized_payload=payload_json,
        )
        session.add(row)
        session.flush()
        return row

    @staticmethod
    def get_by_analysis_id(session: Session, analysis_id: str) -> AiAnalysisRecord | None:
        return session.get(AiAnalysisRecord, analysis_id)

    @staticmethod
    def list_analyses(
        session: Session,
        *,
        browser_event_id: str | None = None,
        limit: int = 25,
        offset: int = 0,
    ) -> list[AiAnalysisRecord]:
        stmt = select(AiAnalysisRecord).order_by(
            AiAnalysisRecord.generated_at.desc(),
            AiAnalysisRecord.analysis_id.asc(),
        )
        if browser_event_id:
            stmt = stmt.where(AiAnalysisRecord.browser_event_id == browser_event_id)
        stmt = stmt.limit(max(1, min(limit, 100))).offset(max(0, offset))
        return list(session.scalars(stmt).all())

    @staticmethod
    def count(session: Session, *, browser_event_id: str | None = None) -> int:
        stmt = select(func.count()).select_from(AiAnalysisRecord)
        if browser_event_id:
            stmt = stmt.where(AiAnalysisRecord.browser_event_id == browser_event_id)
        return int(session.scalar(stmt) or 0)

    @staticmethod
    def prune_expired(session: Session, cutoff_utc: datetime) -> int:
        cutoff = _ensure_utc(cutoff_utc)
        result = session.execute(
            delete(AiAnalysisRecord).where(AiAnalysisRecord.generated_at < cutoff)
        )
        return int(result.rowcount or 0)

