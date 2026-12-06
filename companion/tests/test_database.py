"""Test N: SQLite migrations, transactions, locking, persistence across restart, and retention pruning."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from tests.conftest import MutableClock, make_valid_event
from tokentrace.application.retention_service import RetentionService
from tokentrace.domain.events.browser_exposure import BrowserExposureEvent
from tokentrace.infrastructure.persistence.database import (
    create_session_factory,
    create_sqlite_engine,
    get_schema_status,
    upgrade_database,
)
from tokentrace.infrastructure.persistence.models import BrowserObservation
from tokentrace.infrastructure.persistence.repositories import BrowserObservationRepository


def test_n_database_migrations_transactions_locking_and_retention(tmp_path: Path) -> None:
    db_path = tmp_path / "data" / "tokentrace.db"
    clock = MutableClock()

    # Fresh migration and repeat migration idempotency
    upgrade_database(db_path)
    upgrade_database(db_path)

    engine = create_sqlite_engine(db_path, busy_timeout_ms=100)
    status = get_schema_status(engine, db_path)
    assert status["upgraded"] is True

    sf = create_session_factory(engine)
    e1 = BrowserExposureEvent.model_validate(make_valid_event())
    e2 = BrowserExposureEvent.model_validate(make_valid_event())

    # Insert and explicit rollback
    with sf() as db:
        BrowserObservationRepository.insert_if_absent(db, e1, clock.current)
        db.rollback()
        assert BrowserObservationRepository.count(db) == 0

    # Insert e1 at t=0, e2 at t=+15 days
    with sf() as db:
        assert BrowserObservationRepository.insert_if_absent(db, e1, clock.current) is True
        db.commit()

    clock.advance(days=15)
    with sf() as db:
        assert BrowserObservationRepository.insert_if_absent(db, e2, clock.current) is True
        db.commit()

    # Unique primary-key constraint check via ORM add
    with sf() as db:
        dup = BrowserObservation(
            event_id=str(e1.event_id),
            schema_version="1.0",
            event_type="browser.exposure.observed",
            occurred_at=clock.current,
            ingested_at=clock.current,
            producer_component="chrome-extension",
            producer_version="2.0.0",
            source_origin="https://app.example",
            destination_origin="https://collector.example",
            request_method="POST",
            candidate_source="localStorage",
            candidate_kind="auth_named",
            candidate_label="access_token",
            match_type="exact_hmac_fingerprint",
        )
        db.add(dup)
        try:
            db.commit()
            raise AssertionError("Expected IntegrityError on duplicate PK")
        except IntegrityError:
            db.rollback()

    # Persistence across engine dispose + reopen
    engine.dispose()
    engine2 = create_sqlite_engine(db_path, busy_timeout_ms=100)
    sf2 = create_session_factory(engine2)
    with sf2() as db:
        assert BrowserObservationRepository.count(db) == 2

    # Locked DB check using an external exclusive SQLite transaction
    blocker = sqlite3.connect(str(db_path), timeout=0.05, isolation_level=None)
    try:
        blocker.execute("BEGIN EXCLUSIVE")
        with sf2() as db:
            try:
                BrowserObservationRepository.insert_if_absent(
                    db,
                    BrowserExposureEvent.model_validate(make_valid_event()),
                    clock.current,
                )
                db.commit()
                raise AssertionError("Expected busy/locked OperationalError")
            except Exception as exc:
                assert "locked" in str(exc).lower() or "busy" in str(exc).lower()
                db.rollback()
    finally:
        blocker.execute("ROLLBACK")
        blocker.close()

    # Retention pruning at t=+31 days -> e1 (age 31d) pruned, e2 (age 16d) preserved!
    clock.advance(days=16)
    retention = RetentionService(sf2, retention_days=30, now_fn=clock)
    summary = retention.prune_expired()
    assert summary["pruned_count"] == 1
    with sf2() as db:
        remaining = list(db.scalars(select(BrowserObservation)).all())
        assert [r.event_id for r in remaining] == [str(e2.event_id)]

    engine2.dispose()

