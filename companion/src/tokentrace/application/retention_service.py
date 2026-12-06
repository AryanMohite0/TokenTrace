"""Retention policy calculation and cleanup service."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Callable

from sqlalchemy.orm import Session, sessionmaker

from tokentrace.infrastructure.persistence.repositories import (
    AiAnalysisRepository,
    BrowserObservationRepository,
    ExposureCorrelationRepository,
    MetadataRepository,
    NetworkObservationRepository,
    ZeekRunRepository,
)


class RetentionService:
    """Enforces configurable 30d browser, 7d network observation, and 30d Zeek run retention."""

    def __init__(
        self,
        session_factory: sessionmaker[Session],
        *,
        retention_days: int = 30,
        network_retention_days: int = 7,
        run_retention_days: int = 30,
        now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._retention_days = retention_days
        self._network_retention_days = network_retention_days
        self._run_retention_days = run_retention_days
        self._now = now_fn or (lambda: datetime.now(timezone.utc))

    def get_summary(self) -> dict[str, int]:
        now = self._now()
        browser_cutoff = now - timedelta(days=self._retention_days)
        network_cutoff = now - timedelta(days=self._network_retention_days)
        with self._session_factory() as db:
            total_browser = BrowserObservationRepository.count(db)
            expired_browser = BrowserObservationRepository.count_expired(db, browser_cutoff)
            total_network = NetworkObservationRepository.count(db)
            expired_network = NetworkObservationRepository.count_expired(db, network_cutoff)
            total_ai = AiAnalysisRepository.count(db)
            return {
                "browser_observation_retention_days": self._retention_days,
                "observation_count": total_browser,
                "expired_pending_prune": expired_browser,
                "network_observation_retention_days": self._network_retention_days,
                "network_observation_count": total_network,
                "network_expired_pending_prune": expired_network,
                "ai_analysis_count": total_ai,
            }

    def prune_expired(
        self,
        *,
        retention_days: int | None = None,
        network_retention_days: int | None = None,
        run_retention_days: int | None = None,
    ) -> dict[str, object]:
        days = retention_days if retention_days is not None else self._retention_days
        net_days = network_retention_days if network_retention_days is not None else self._network_retention_days
        run_days = run_retention_days if run_retention_days is not None else self._run_retention_days
        if days < 1 or net_days < 1 or run_days < 1:
            raise ValueError("Retention days must be >= 1")
        now = self._now()
        browser_cutoff = now - timedelta(days=days)
        network_cutoff = now - timedelta(days=net_days)
        run_cutoff = now - timedelta(days=run_days)
        with self._session_factory() as db:
            try:
                deleted_ai = AiAnalysisRepository.prune_expired(db, browser_cutoff)
                deleted_browser = BrowserObservationRepository.prune_expired(db, browser_cutoff)
                deleted_network = NetworkObservationRepository.prune_expired(db, network_cutoff)
                deleted_runs = ZeekRunRepository.prune_completed(db, run_cutoff)
                expired_correlations = ExposureCorrelationRepository.reconcile_expired_sources(db)
                MetadataRepository.upsert(db, "last_prune_at", now.isoformat().replace("+00:00", "Z"), now)
                MetadataRepository.upsert(
                    db,
                    "last_pruned_count",
                    str(deleted_browser + deleted_network + deleted_ai),
                    now,
                )
                db.commit()
                return {
                    "pruned_count": deleted_browser,
                    "network_pruned_count": deleted_network,
                    "ai_pruned_count": deleted_ai,
                    "runs_pruned_count": deleted_runs,
                    "correlations_expired_count": expired_correlations,
                    "retention_days": days,
                    "network_retention_days": net_days,
                    "cutoff_utc": browser_cutoff.isoformat().replace("+00:00", "Z"),
                }
            except Exception:
                db.rollback()
                raise

