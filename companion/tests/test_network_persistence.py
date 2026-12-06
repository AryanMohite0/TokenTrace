"""Tests J, K, and M: Checkpoint recovery, idempotency, limits, and 7-day retention."""

from __future__ import annotations

import json
from pathlib import Path

from sqlalchemy.exc import OperationalError

from tests.conftest import MutableClock
from tokentrace.application.ingest_network_observations import NetworkObservationIngestionService
from tokentrace.application.retention_service import RetentionService
from tokentrace.domain.errors import PersistenceBusyError
from tokentrace.infrastructure.persistence.database import create_session_factory
from tokentrace.infrastructure.persistence.models import ZeekRun
from tokentrace.infrastructure.persistence.repositories import (
    NetworkObservationRepository,
    ZeekCheckpointRepository,
    ZeekRunRepository,
)
from tokentrace.infrastructure.zeek.schemas import CaptureScope, ZeekResourceLimits


def _create_run(sf, run_id: str, log_dir: Path, clock: MutableClock) -> None:
    log_dir.mkdir(parents=True, exist_ok=True)
    with sf() as db:
        ZeekRunRepository.create_run(
            db,
            ZeekRun(
                run_id=run_id,
                status="RUNNING",
                zeek_version="9.0.2",
                image_id="sha256:3e411089",
                capture_interface="eth0",
                capture_mode="docker_eth0",
                capture_scope=CaptureScope.DOCKER_VISIBLE_TRAFFIC.value,
                log_directory=str(log_dir),
                container_name=f"tokentrace-zeek-{run_id}",
                created_at=clock.current,
                started_at=clock.current,
            ),
        )
        db.commit()


def test_j_k_checkpoint_recovery_rotation_and_idempotency(upgraded_engine, tmp_path: Path) -> None:
    sf = create_session_factory(upgraded_engine)
    clock = MutableClock()
    log_dir = tmp_path / "run-logs"
    _create_run(sf, "run-jk", log_dir, clock)

    http_log = log_dir / "http.log"
    rec1 = {"ts": 1765000001.0, "uid": "C1", "host": "a.example", "method": "GET", "status_code": 200}
    rec2 = {"ts": 1765000002.0, "uid": "C2", "host": "b.example", "method": "POST", "status_code": 201}
    http_log.write_text(json.dumps(rec1) + "\n", encoding="utf-8")

    svc = NetworkObservationIngestionService(sf, now_fn=clock)

    # 1. Simulate DB commit failure before commit -> checkpoint must NOT advance
    class FailingCommitProxy:
        def __init__(self, inner):
            self._inner = inner

        def __enter__(self):
            self._s = self._inner()
            return self

        def __exit__(self, *args):
            self._s.close()

        def __getattr__(self, item):
            return getattr(self._s, item)

        def commit(self):
            raise OperationalError("COMMIT", {}, Exception("database is locked"))

    failing_svc = NetworkObservationIngestionService(lambda: FailingCommitProxy(sf), now_fn=clock)
    try:
        failing_svc.ingest_run_logs("run-jk")
        raise AssertionError("Expected PersistenceBusyError")
    except PersistenceBusyError:
        pass

    with sf() as db:
        assert NetworkObservationRepository.count(db) == 0
        assert ZeekCheckpointRepository.get(db, "run-jk", "http.log") is None

    # 2. Retry succeeds and persists rec1 + checkpoint
    r1 = svc.ingest_run_logs("run-jk")
    assert r1.inserted_count == 1
    assert r1.total_run_observations == 1

    # 3. Repeated ingestion is idempotent (0 new inserts)
    r_dup = svc.ingest_run_logs("run-jk")
    assert r_dup.inserted_count == 0
    assert r_dup.total_run_observations == 1

    # 4. Simulate log rotation (file replaced with rec2, new header signature) -> resets offset safely
    http_log.write_text(json.dumps(rec2) + "\n", encoding="utf-8")
    r_rot = svc.ingest_run_logs("run-jk")
    assert r_rot.inserted_count == 1
    assert r_rot.total_run_observations == 2

    # Re-ingesting rotated file containing rec1 + rec2 does not duplicate either
    http_log.write_text(json.dumps(rec1) + "\n" + json.dumps(rec2) + "\n", encoding="utf-8")
    r_both = svc.ingest_run_logs("run-jk")
    assert r_both.inserted_count == 0
    assert r_both.duplicate_count == 2
    with sf() as db:
        assert NetworkObservationRepository.count(db) == 2


def test_m_storage_budget_and_network_retention_pruning(upgraded_engine, tmp_path: Path) -> None:
    sf = create_session_factory(upgraded_engine)
    clock = MutableClock()
    log_dir = tmp_path / "run-limits"
    _create_run(sf, "run-lim", log_dir, clock)

    conn_log = log_dir / "conn.log"
    lines = [
        json.dumps(
            {
                "ts": 1765000000.0 + i,
                "uid": f"C{i}",
                "id.orig_h": "192.168.65.3",
                "id.orig_p": 40000 + i,
                "id.resp_h": "1.1.1.1",
                "id.resp_p": 80,
                "proto": "tcp",
            }
        )
        for i in range(5)
    ]
    conn_log.write_text("\n".join(lines) + "\n", encoding="utf-8")

    # Cap total observations per run at 3
    svc = NetworkObservationIngestionService(
        sf,
        limits=ZeekResourceLimits(max_observations_per_run=3),
        now_fn=clock,
    )
    res = svc.ingest_run_logs("run-lim")
    assert res.inserted_count == 3
    assert res.budget_exhausted is True

    # Storage size cap enforcement
    big_svc = NetworkObservationIngestionService(
        sf,
        limits=ZeekResourceLimits(max_run_log_bytes=50),
        now_fn=clock,
    )
    res_big = big_svc.ingest_run_logs("run-lim")
    assert res_big.storage_limit_exceeded is True

    # 7-day retention pruning removes expired network observations cleanly
    clock.advance(days=8)
    ret = RetentionService(sf, network_retention_days=7, now_fn=clock)
    summary = ret.prune_expired()
    assert summary["network_pruned_count"] == 3
    with sf() as db:
        assert NetworkObservationRepository.count(db) == 0

