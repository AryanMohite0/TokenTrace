"""Browser exposure batch ingestion service with idempotency and durable acks."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Callable
from uuid import UUID

from pydantic import ValidationError
from sqlalchemy.exc import OperationalError, SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from tokentrace.domain.errors import CompanionError, PersistenceBusyError
from tokentrace.domain.events.browser_exposure import (
    MAX_BATCH_EVENTS,
    MAX_EVENT_BYTES,
    BrowserExposureEvent,
    BrowserObservationBatchResponse,
    RejectedEventDetail,
)
from tokentrace.infrastructure.persistence.repositories import BrowserObservationRepository


def _safe_event_id(raw_item: Any) -> str | None:
    if not isinstance(raw_item, dict):
        return None
    raw_id = raw_item.get("event_id")
    if not isinstance(raw_id, str):
        return None
    try:
        parsed = UUID(raw_id)
        return str(parsed)
    except Exception:
        return None


class BrowserEventIngestionService:
    """Validates and transactionally persists sanitized browser.exposure.observed batches."""

    def __init__(
        self,
        session_factory: sessionmaker[Session],
        *,
        max_batch_events: int = MAX_BATCH_EVENTS,
        max_event_bytes: int = MAX_EVENT_BYTES,
        now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._max_batch_events = max_batch_events
        self._max_event_bytes = max_event_bytes
        self._now = now_fn or (lambda: datetime.now(timezone.utc))

    def ingest_batch(self, raw_payload: Any) -> tuple[int, BrowserObservationBatchResponse]:
        if not isinstance(raw_payload, dict) or set(raw_payload.keys()) != {"events"}:
            raise CompanionError(
                "invalid_batch_envelope",
                "Batch request body must be a JSON object with only an 'events' array.",
                422,
            )

        raw_events = raw_payload.get("events")
        if not isinstance(raw_events, list):
            raise CompanionError("invalid_batch_events", "'events' must be an array.", 422)
        if len(raw_events) > self._max_batch_events:
            raise CompanionError(
                "batch_too_large",
                f"Batch exceeds maximum of {self._max_batch_events} events.",
                413,
            )

        if len(raw_events) == 0:
            return 200, BrowserObservationBatchResponse(
                outcome="accepted",
                acceptedEventIds=[],
                rejected=[],
                duplicateCount=0,
                errorCode=None,
            )

        valid_events: list[BrowserExposureEvent] = []
        rejected: list[RejectedEventDetail] = []

        for idx, raw_item in enumerate(raw_events):
            safe_id = _safe_event_id(raw_item)
            try:
                serialized_len = len(json.dumps(raw_item, separators=(",", ":")).encode("utf-8"))
                if serialized_len > self._max_event_bytes:
                    rejected.append(
                        RejectedEventDetail(
                            index=idx,
                            event_id=safe_id,
                            code="event_too_large",
                            reason=f"Event exceeds maximum size of {self._max_event_bytes} bytes.",
                        )
                    )
                    continue
                validated = BrowserExposureEvent.model_validate(raw_item)
                valid_events.append(validated)
            except (ValidationError, TypeError, ValueError):
                rejected.append(
                    RejectedEventDetail(
                        index=idx,
                        event_id=safe_id,
                        code="validation_error",
                        reason="Event failed browser exposure schema validation.",
                    )
                )

        if not valid_events:
            return 422, BrowserObservationBatchResponse(
                outcome="permanent_rejection",
                acceptedEventIds=[],
                rejected=rejected,
                duplicateCount=0,
                errorCode="permanent_rejection",
            )

        now = self._now()
        accepted_ids: list[str] = []
        duplicate_count = 0

        with self._session_factory() as db:
            try:
                seen_in_batch: set[str] = set()
                for event in valid_events:
                    eid = str(event.event_id)
                    if eid in seen_in_batch:
                        duplicate_count += 1
                        continue
                    seen_in_batch.add(eid)
                    inserted = BrowserObservationRepository.insert_if_absent(db, event, now)
                    if not inserted:
                        duplicate_count += 1
                    accepted_ids.append(eid)
                db.commit()
            except OperationalError as exc:
                db.rollback()
                if "locked" in str(exc).lower() or "busy" in str(exc).lower():
                    raise PersistenceBusyError() from exc
                raise CompanionError("database_error", "Database write error; no events were acknowledged.", 503) from exc
            except SQLAlchemyError as exc:
                db.rollback()
                raise CompanionError("database_error", "Database write error; no events were acknowledged.", 503) from exc

        if rejected:
            return 207, BrowserObservationBatchResponse(
                outcome="partially_accepted",
                acceptedEventIds=accepted_ids,
                rejected=rejected,
                duplicateCount=duplicate_count,
                errorCode="partial_rejection",
            )

        return 200, BrowserObservationBatchResponse(
            outcome="accepted",
            acceptedEventIds=accepted_ids,
            rejected=[],
            duplicateCount=duplicate_count,
            errorCode=None,
        )

