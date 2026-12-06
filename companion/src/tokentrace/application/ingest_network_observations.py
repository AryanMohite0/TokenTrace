"""Internal transactional ingestion of normalized Zeek network observations into SQLite."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from sqlalchemy.exc import OperationalError, SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from tokentrace.domain.errors import CompanionError, PersistenceBusyError
from tokentrace.infrastructure.persistence.repositories import (
    NetworkObservationRepository,
    ZeekCheckpointRepository,
    ZeekRunRepository,
)
from tokentrace.infrastructure.zeek.log_reader import (
    discover_supported_log_files,
    measure_directory_bytes,
    read_zeek_log_incremental,
)
from tokentrace.infrastructure.zeek.schemas import (
    CaptureScope,
    DEFAULT_ZEEK_LIMITS,
    ZeekResourceLimits,
)


@dataclass(frozen=True, slots=True)
class RunIngestionResult:
    run_id: str
    inserted_count: int
    duplicate_count: int
    skipped_count: int
    total_run_observations: int
    committed_logs: tuple[str, ...]
    budget_exhausted: bool = False
    storage_limit_exceeded: bool = False


class NetworkObservationIngestionService:
    """Reads incremental Zeek log chunks and persists observations + checkpoints atomically."""

    def __init__(
        self,
        session_factory: sessionmaker[Session],
        *,
        limits: ZeekResourceLimits = DEFAULT_ZEEK_LIMITS,
        now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._limits = limits
        self._now = now_fn or (lambda: datetime.now(timezone.utc))

    def ingest_run_logs(self, run_id: str) -> RunIngestionResult:
        with self._session_factory() as db:
            run = ZeekRunRepository.get_by_id(db, run_id)
            if run is None:
                raise CompanionError("run_not_found", f"Zeek run {run_id!r} was not found.", 404)
            log_dir = Path(run.log_directory)
            capture_interface = run.capture_interface
            capture_scope = CaptureScope(run.capture_scope)
            current_total = int(run.observations_count or 0)
            checkpoints = {
                cp.log_name: cp
                for cp in ZeekCheckpointRepository.list_for_run(db, run_id)
            }

        if measure_directory_bytes(log_dir) > self._limits.max_run_log_bytes:
            return RunIngestionResult(
                run_id=run_id,
                inserted_count=0,
                duplicate_count=0,
                skipped_count=0,
                total_run_observations=current_total,
                committed_logs=(),
                storage_limit_exceeded=True,
            )

        remaining_budget = max(0, self._limits.max_observations_per_run - current_total)
        if remaining_budget == 0:
            return RunIngestionResult(
                run_id=run_id,
                inserted_count=0,
                duplicate_count=0,
                skipped_count=0,
                total_run_observations=current_total,
                committed_logs=(),
                budget_exhausted=True,
            )

        log_files = discover_supported_log_files(log_dir)
        chunks = []
        for checkpoint_name, base_log_name, file_path in log_files:
            if remaining_budget <= 0:
                break
            cp = checkpoints.get(checkpoint_name)
            chunk = read_zeek_log_incremental(
                file_path,
                log_name=base_log_name,
                run_id=run_id,
                last_signature=cp.file_signature if cp else None,
                last_offset=cp.byte_offset if cp else 0,
                capture_interface=capture_interface,
                capture_scope=capture_scope,
                limits=self._limits,
                remaining_run_budget=remaining_budget,
            )
            if chunk is not None:
                chunks.append((checkpoint_name, chunk))
                remaining_budget -= len(chunk.events)

        if not chunks:
            return RunIngestionResult(
                run_id=run_id,
                inserted_count=0,
                duplicate_count=0,
                skipped_count=0,
                total_run_observations=current_total,
                committed_logs=(),
            )

        now = self._now()
        inserted_total = 0
        duplicate_total = 0
        skipped_total = 0
        committed_logs: list[str] = []

        with self._session_factory() as db:
            try:
                run = ZeekRunRepository.get_by_id(db, run_id)
                if run is None:
                    raise CompanionError("run_not_found", f"Zeek run {run_id!r} was not found.", 404)

                for checkpoint_name, chunk in chunks:
                    for event in chunk.events:
                        if NetworkObservationRepository.insert_if_absent(db, event, now):
                            inserted_total += 1
                        else:
                            duplicate_total += 1
                    skipped_total += chunk.skipped_count

                    prior = ZeekCheckpointRepository.get(db, run_id, checkpoint_name)
                    prior_parsed = int(prior.records_parsed) if prior else 0
                    prior_skipped = int(prior.records_skipped) if prior else 0
                    ZeekCheckpointRepository.upsert(
                        db,
                        run_id=run_id,
                        log_name=checkpoint_name,
                        file_signature=chunk.file_signature,
                        byte_offset=chunk.new_offset,
                        records_parsed=prior_parsed + chunk.parsed_count,
                        records_skipped=prior_skipped + chunk.skipped_count,
                        updated_at=now,
                    )
                    committed_logs.append(checkpoint_name)

                run.observations_count = int(run.observations_count or 0) + inserted_total
                run.skipped_count = int(run.skipped_count or 0) + skipped_total
                db.commit()
                new_total = int(run.observations_count)
            except OperationalError as exc:
                db.rollback()
                if "locked" in str(exc).lower() or "busy" in str(exc).lower():
                    raise PersistenceBusyError() from exc
                raise CompanionError("database_error", "Failed to persist network observations.", 503) from exc
            except SQLAlchemyError as exc:
                db.rollback()
                raise CompanionError("database_error", "Failed to persist network observations.", 503) from exc

        return RunIngestionResult(
            run_id=run_id,
            inserted_count=inserted_total,
            duplicate_count=duplicate_total,
            skipped_count=skipped_total,
            total_run_observations=new_total,
            committed_logs=tuple(committed_logs),
            budget_exhausted=new_total >= self._limits.max_observations_per_run,
        )

