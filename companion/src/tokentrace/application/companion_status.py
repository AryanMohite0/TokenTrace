"""Safe readiness and companion status queries."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Callable

from sqlalchemy.orm import Session, sessionmaker

from tokentrace import __version__
from tokentrace.application.pairing_service import PairingService
from tokentrace.config import CompanionSettings
from tokentrace.infrastructure.persistence.database import get_schema_status
from tokentrace.infrastructure.persistence.repositories import (
    BrowserObservationRepository,
    PairingSessionRepository,
)


class CompanionStatusService:
    def __init__(
        self,
        settings: CompanionSettings,
        engine,
        session_factory: sessionmaker[Session],
        pairing_service: PairingService,
        *,
        now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        self._settings = settings
        self._engine = engine
        self._session_factory = session_factory
        self._pairing_service = pairing_service
        self._now = now_fn or (lambda: datetime.now(timezone.utc))

    def get_health(self) -> dict[str, object]:
        now = self._now()
        db_ready = False
        active_sessions = 0
        try:
            schema = get_schema_status(self._engine, self._settings.db_path)
            db_ready = bool(schema["upgraded"])
            if db_ready:
                with self._session_factory() as db:
                    active_sessions = PairingSessionRepository.count_active(
                        db,
                        extension_id=self._settings.extension_id,
                        now_utc=now,
                    )
        except Exception:
            db_ready = False

        return {
            "status": "ok" if db_ready else "degraded",
            "api_version": "1.0",
            "companion_version": __version__,
            "database_ready": db_ready,
            "pairing_available": self._pairing_service.has_active_challenge(),
            "extension_paired": active_sessions > 0,
        }

    def get_capabilities(self) -> dict[str, object]:
        return {
            "api_version": "1.0",
            "companion_version": __version__,
            "modes": ["personal", "developer"],
            "features": {
                "browser_ingestion": True,
                "zeek_network": True,
                "correlation": True,
                "gemini": bool(self._settings.gemini_enabled),
            },
            "limits": {
                "max_batch_events": self._settings.max_batch_events,
                "max_event_bytes": self._settings.max_event_bytes,
                "max_batch_bytes": self._settings.max_batch_bytes,
            },
        }

    def get_authenticated_status(self, session_info: dict[str, object]) -> dict[str, object]:
        with self._session_factory() as db:
            obs_count = BrowserObservationRepository.count(db)
        expires_at = session_info["expires_at"]
        expires_iso = (
            expires_at.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
            if isinstance(expires_at, datetime)
            else str(expires_at)
        )
        return {
            "paired": True,
            "session_id": session_info["session_id"],
            "session_expires_at": expires_iso,
            "observation_count": obs_count,
            "retention_days": self._settings.retention_days,
            "capabilities": {
                "browser_ingestion": True,
                "zeek_network": True,
                "correlation": True,
                "gemini": bool(self._settings.gemini_enabled),
            },
        }

