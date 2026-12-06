"""Phase 4 corrective hardening regression test suite (Scenarios A-R)."""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

import jsonschema
import pytest
from alembic import command
from pydantic import ValidationError
from sqlalchemy import delete, event, select, text

from tokentrace.application.correlation_service import MAX_NETWORK_ROWS_PER_WINDOW, CorrelationService
from tokentrace.application.retention_service import RetentionService
from tokentrace.domain.events.browser_exposure import BrowserExposureEvent
from tokentrace.domain.events.correlation import (
    CorrelationOutcome,
    CorrelationProvenance,
    ExposureCorrelationEvent,
)
from tokentrace.domain.events.network_observation import (
    NetworkConnectionEvent,
    NetworkDnsEvent,
    NetworkHttpEvent,
    NetworkTlsEvent,
)
from tokentrace.infrastructure.persistence.database import (
    build_alembic_config,
    create_session_factory,
    create_sqlite_engine,
    get_schema_status,
    upgrade_database,
)
from tokentrace.infrastructure.persistence.models import (
    ExposureCorrelation,
    ExposureCorrelationCandidate,
    ZeekRun,
)
from tokentrace.infrastructure.persistence.repositories import (
    BrowserObservationRepository,
    ExposureCorrelationRepository,
    NetworkObservationRepository,
    ZeekRunRepository,
)

from .conftest import REPO_ROOT, ext_headers, make_valid_event

CORRELATION_SCHEMA_PATH = REPO_ROOT / "shared" / "contracts" / "exposure-correlation.v1.schema.json"


def _seed_browser_obs(
    session,
    *,
    event_id: str | None = None,
    occurred_at: str = "2026-12-06T12:00:00.000Z",
    source_origin: str = "https://app.example",
    destination_origin: str = "https://collector.example",
    request_method: str = "POST",
    ingested_at: datetime | None = None,
) -> str:
    ev_dict = make_valid_event(
        event_id=event_id,
        occurred_at=occurred_at,
        source_origin=source_origin,
        destination_origin=destination_origin,
        request_method=request_method,
    )
    ev = BrowserExposureEvent.model_validate(ev_dict)
    now = ingested_at or datetime(2026, 12, 6, 12, 0, 1, tzinfo=timezone.utc)
    BrowserObservationRepository.insert_if_absent(session, ev, now)
    return str(ev.event_id)


def _seed_zeek_run(
    session,
    *,
    run_id: str,
    capture_scope: str = "docker_visible_traffic",
    capture_mode: str = "docker_eth0",
    status: str = "RUNNING",
    started_at: datetime | None = None,
    stopped_at: datetime | None = None,
) -> None:
    base = started_at or datetime(2026, 12, 6, 11, 59, 0, tzinfo=timezone.utc)
    ZeekRunRepository.create_run(
        session,
        ZeekRun(
            run_id=run_id,
            status=status,
            zeek_version="9.0.2",
            image_id="sha256:test",
            capture_interface="eth0",
            capture_mode=capture_mode,
            capture_scope=capture_scope,
            log_directory="runs/" + run_id,
            container_name="tokentrace-zeek-" + run_id,
            created_at=base,
            started_at=base,
            stopped_at=stopped_at,
        ),
    )
    session.flush()


def _seed_conn(
    session,
    *,
    run_id: str,
    zeek_uid: str,
    occurred_at: str = "2026-12-06T12:00:01.000Z",
    dest_ip: str = "203.0.113.10",
    dest_port: int = 443,
    protocol: str = "tcp",
    service: str | None = "ssl",
    capture_scope: str = "docker_visible_traffic",
    ingested_at: datetime | None = None,
) -> str:
    ev = NetworkConnectionEvent.model_validate(
        {
            "schema_version": "1.0",
            "event_id": str(uuid4()),
            "event_type": "network.connection.observed",
            "occurred_at": occurred_at,
            "producer": {"component": "docker-zeek-parser", "version": "2.0.0"},
            "zeek_run_id": run_id,
            "sensor_id": "tokentrace-docker-zeek",
            "capture_interface": "eth0",
            "capture_scope": capture_scope,
            "payload": {
                "zeek_uid": zeek_uid,
                "source_ip": "172.17.0.2",
                "source_port": 51000,
                "destination_ip": dest_ip,
                "destination_port": dest_port,
                "protocol": protocol,
                "service": service,
            },
        }
    )
    NetworkObservationRepository.insert_if_absent(
        session, ev, ingested_at or datetime(2026, 12, 6, 12, 0, 2, tzinfo=timezone.utc)
    )
    return str(ev.event_id)


def _seed_tls(
    session,
    *,
    run_id: str,
    zeek_uid: str,
    occurred_at: str = "2026-12-06T12:00:01.000Z",
    server_name: str | None = "collector.example",
    established: bool = True,
    capture_scope: str = "docker_visible_traffic",
    ingested_at: datetime | None = None,
) -> str:
    ev = NetworkTlsEvent.model_validate(
        {
            "schema_version": "1.0",
            "event_id": str(uuid4()),
            "event_type": "network.tls.observed",
            "occurred_at": occurred_at,
            "producer": {"component": "docker-zeek-parser", "version": "2.0.0"},
            "zeek_run_id": run_id,
            "sensor_id": "tokentrace-docker-zeek",
            "capture_interface": "eth0",
            "capture_scope": capture_scope,
            "payload": {
                "zeek_uid": zeek_uid,
                "server_name": server_name,
                "tls_version": "TLSv13",
                "established": established,
            },
        }
    )
    NetworkObservationRepository.insert_if_absent(
        session, ev, ingested_at or datetime(2026, 12, 6, 12, 0, 2, tzinfo=timezone.utc)
    )
    return str(ev.event_id)


def _seed_http(
    session,
    *,
    run_id: str,
    zeek_uid: str,
    occurred_at: str = "2026-12-06T12:00:01.000Z",
    hostname: str = "collector.example",
    http_method: str = "POST",
    capture_scope: str = "docker_visible_traffic",
    ingested_at: datetime | None = None,
) -> str:
    ev = NetworkHttpEvent.model_validate(
        {
            "schema_version": "1.0",
            "event_id": str(uuid4()),
            "event_type": "network.http.observed",
            "occurred_at": occurred_at,
            "producer": {"component": "docker-zeek-parser", "version": "2.0.0"},
            "zeek_run_id": run_id,
            "sensor_id": "tokentrace-docker-zeek",
            "capture_interface": "eth0",
            "capture_scope": capture_scope,
            "payload": {
                "zeek_uid": zeek_uid,
                "hostname": hostname,
                "http_method": http_method,
                "response_status": 200,
            },
        }
    )
    NetworkObservationRepository.insert_if_absent(
        session, ev, ingested_at or datetime(2026, 12, 6, 12, 0, 2, tzinfo=timezone.utc)
    )
    return str(ev.event_id)


def _seed_dns(
    session,
    *,
    run_id: str,
    zeek_uid: str | None = "Cdns001",
    occurred_at: str = "2026-12-06T11:59:59.000Z",
    query_name: str = "collector.example",
    answers: list[str] | None = None,
    capture_scope: str = "docker_visible_traffic",
    ingested_at: datetime | None = None,
) -> str:
    ev = NetworkDnsEvent.model_validate(
        {
            "schema_version": "1.0",
            "event_id": str(uuid4()),
            "event_type": "network.dns.observed",
            "occurred_at": occurred_at,
            "producer": {"component": "docker-zeek-parser", "version": "2.0.0"},
            "zeek_run_id": run_id,
            "sensor_id": "tokentrace-docker-zeek",
            "capture_interface": "eth0",
            "capture_scope": capture_scope,
            "payload": {
                "zeek_uid": zeek_uid,
                "query_name": query_name,
                "query_type": "A",
                "response_code": "NOERROR",
                "answers": answers or ["203.0.113.10"],
            },
        }
    )
    NetworkObservationRepository.insert_if_absent(
        session, ev, ingested_at or datetime(2026, 12, 6, 12, 0, 2, tzinfo=timezone.utc)
    )
    return str(ev.event_id)


def _pair_and_get_token(app_ctx) -> str:
    res = app_ctx["client"].post(
        "/api/v1/pair",
        headers=ext_headers(),
        json={"pairing_code": app_ctx["code"]},
    )
    assert res.status_code == 200
    return res.json()["access_token"]


def test_a_windows_chrome_plus_docker_dns_ssl_never_correlates(app_ctx) -> None:
    """Scenario A: exact previously failing capture-scope defect must NOT return correlated."""
    app = app_ctx["app"]
    token = _pair_and_get_token(app_ctx)

    with app.state.session_factory() as db:
        b_id = _seed_browser_obs(
            db,
            destination_origin="https://winchrome-target.example",
            occurred_at="2026-12-06T12:00:00.000Z",
            request_method="POST",
        )
        _seed_zeek_run(db, run_id="run-docker-eth0", capture_scope="docker_visible_traffic", capture_mode="docker_eth0")
        _seed_dns(
            db,
            run_id="run-docker-eth0",
            zeek_uid="Cdnswin1",
            occurred_at="2026-12-06T11:59:59.000Z",
            query_name="winchrome-target.example",
            answers=["198.51.100.42"],
            capture_scope="docker_visible_traffic",
        )
        _seed_conn(
            db,
            run_id="run-docker-eth0",
            zeek_uid="Cconnwin1",
            occurred_at="2026-12-06T12:00:01.000Z",
            dest_ip="198.51.100.42",
            dest_port=443,
            protocol="tcp",
            service="ssl",
            capture_scope="docker_visible_traffic",
        )
        _seed_tls(
            db,
            run_id="run-docker-eth0",
            zeek_uid="Cconnwin1",
            occurred_at="2026-12-06T12:00:01.000Z",
            server_name="winchrome-target.example",
            established=True,
            capture_scope="docker_visible_traffic",
        )
        db.commit()

    res = app_ctx["client"].post(
        "/api/v1/correlations/run",
        headers=ext_headers(token),
        json={"time_window_seconds": 10},
    )
    assert res.status_code == 200
    body = res.json()
    item = body["correlations"][0]
    assert item["browser_event_id"] == b_id
    assert item["outcome"] == "outside_capture_scope"
    assert item["outcome"] != "correlated"
    assert item["capture_scope"] == "docker_visible_traffic"
    assert item["candidate_count"] == 0
    assert item["candidate_zeek_uids"] == []
    assert item["candidate_network_event_ids"] == []

    # Zeek records stay preserved independently as unlinked network entries on timeline
    tl = app_ctx["client"].get("/api/v1/timeline", headers=ext_headers(token)).json()
    net_entries = [entry for entry in tl["items"] if entry["entry_type"] == "network_observation"]
    assert len(net_entries) == 3
    assert all(entry["correlation_status"] == "unlinked" for entry in net_entries)


def test_b_same_scenario_with_container_originated_traffic_never_correlates(app_ctx) -> None:
    """Scenario B: container_originated_traffic + compatible DNS/IP/port/SSL/time must NOT correlate."""
    app = app_ctx["app"]
    token = _pair_and_get_token(app_ctx)

    with app.state.session_factory() as db:
        b_id = _seed_browser_obs(
            db,
            destination_origin="https://winchrome-target.example",
            occurred_at="2026-12-06T12:00:00.000Z",
            request_method="POST",
        )
        _seed_zeek_run(
            db,
            run_id="run-container",
            capture_scope="container_originated_traffic",
            capture_mode="controlled_test",
        )
        _seed_dns(
            db,
            run_id="run-container",
            zeek_uid="Cdns-ct1",
            occurred_at="2026-12-06T11:59:59.000Z",
            query_name="winchrome-target.example",
            answers=["198.51.100.42"],
            capture_scope="container_originated_traffic",
        )
        _seed_conn(
            db,
            run_id="run-container",
            zeek_uid="Cconn-ct1",
            occurred_at="2026-12-06T12:00:01.000Z",
            dest_ip="198.51.100.42",
            dest_port=443,
            protocol="tcp",
            service="ssl",
            capture_scope="container_originated_traffic",
        )
        _seed_tls(
            db,
            run_id="run-container",
            zeek_uid="Cconn-ct1",
            occurred_at="2026-12-06T12:00:01.000Z",
            server_name="winchrome-target.example",
            established=True,
            capture_scope="container_originated_traffic",
        )
        db.commit()

    res = app_ctx["client"].post(
        "/api/v1/correlations/run",
        headers=ext_headers(token),
        json={"time_window_seconds": 10},
    )
    assert res.status_code == 200
    item = res.json()["correlations"][0]
    assert item["browser_event_id"] == b_id
    assert item["outcome"] == "insufficient_evidence"
    assert item["outcome"] != "correlated"
    assert "browser_capture_scope_provenance" in item["unavailable_fields"]
    assert "shared_request_flow_identifier" in item["unavailable_fields"]


def test_c_d_compatible_attributes_and_missing_shared_identity_never_manufacture_correlated(app_ctx) -> None:
    """Scenarios C & D: hostname/IP/port/method/time & missing shared identity never produce correlated."""
    app = app_ctx["app"]
    token = _pair_and_get_token(app_ctx)

    with app.state.session_factory() as db:
        b_http_match = _seed_browser_obs(
            db,
            destination_origin="http://plain.example",
            request_method="GET",
            occurred_at="2026-12-06T12:00:00.000Z",
        )
        b_hostonly = _seed_browser_obs(
            db,
            destination_origin="http://hostonly.example",
            request_method="GET",
            occurred_at="2026-12-06T12:03:00.000Z",
        )
        b_bad_method = _seed_browser_obs(
            db,
            destination_origin="http://beta.example",
            request_method="POST",
            occurred_at="2026-12-06T12:05:00.000Z",
        )
        b_unrelated = _seed_browser_obs(
            db,
            destination_origin="https://alpha.example",
            occurred_at="2026-12-06T12:08:00.000Z",
        )
        b_notel = _seed_browser_obs(
            db,
            destination_origin="https://quiet.example",
            occurred_at="2026-12-06T12:15:00.000Z",
        )

        _seed_zeek_run(db, run_id="run-ct", capture_scope="container_originated_traffic", capture_mode="controlled_test")
        # Compatible HTTP host + port + GET + time still cannot prove shared request identity
        _seed_conn(db, run_id="run-ct", zeek_uid="Cplain", occurred_at="2026-12-06T12:00:01.000Z", dest_port=80, service="http", capture_scope="container_originated_traffic")
        _seed_http(db, run_id="run-ct", zeek_uid="Cplain", occurred_at="2026-12-06T12:00:01.000Z", hostname="plain.example", http_method="GET", capture_scope="container_originated_traffic")

        # Hostname only (no conn.log)
        _seed_http(db, run_id="run-ct", zeek_uid="Chostonly", occurred_at="2026-12-06T12:03:01.000Z", hostname="hostonly.example", http_method="GET", capture_scope="container_originated_traffic")

        # Contradicted HTTP method
        _seed_conn(db, run_id="run-ct", zeek_uid="Cbeta", occurred_at="2026-12-06T12:05:01.000Z", dest_port=80, service="http", capture_scope="container_originated_traffic")
        _seed_http(db, run_id="run-ct", zeek_uid="Cbeta", occurred_at="2026-12-06T12:05:01.000Z", hostname="beta.example", http_method="GET", capture_scope="container_originated_traffic")

        # Unrelated host at same timestamp
        _seed_conn(db, run_id="run-ct", zeek_uid="Calpha", occurred_at="2026-12-06T12:08:00.500Z", dest_port=443, service="ssl", capture_scope="container_originated_traffic")
        _seed_tls(db, run_id="run-ct", zeek_uid="Calpha", occurred_at="2026-12-06T12:08:00.500Z", server_name="other.example", capture_scope="container_originated_traffic")
        db.commit()

    res = app_ctx["client"].post("/api/v1/correlations/run", headers=ext_headers(token), json={"time_window_seconds": 10})
    assert res.status_code == 200
    by_b = {item["browser_event_id"]: item for item in res.json()["correlations"]}
    assert by_b[b_http_match]["outcome"] == "insufficient_evidence"
    assert by_b[b_hostonly]["outcome"] == "insufficient_evidence"
    assert "conn_port_transport" in by_b[b_hostonly]["unavailable_fields"]
    assert by_b[b_bad_method]["outcome"] == "uncorrelated"
    assert "http_method_mismatch" in by_b[b_bad_method]["contradictions"]
    assert by_b[b_unrelated]["outcome"] == "uncorrelated"
    assert by_b[b_notel]["outcome"] == "network_telemetry_unavailable"
    assert all(item["outcome"] != "correlated" for item in by_b.values())


def test_e_multi_run_ambiguous_preserves_provenance_restarts_and_idempotency(tmp_path: Path) -> None:
    """Scenario E: multi-run ambiguous retains per-candidate run_id/scope across DB restart & idempotency."""
    db_path = tmp_path / "data" / "tokentrace.db"
    upgrade_database(db_path)
    engine = create_sqlite_engine(db_path)
    sf = create_session_factory(engine)
    svc = CorrelationService(sf)

    with sf() as db:
        b_id = _seed_browser_obs(db, destination_origin="https://api.example", request_method="POST")
        for rid, uid in [("run-A", "CuidA"), ("run-B", "CuidB")]:
            _seed_zeek_run(
                db,
                run_id=rid,
                capture_scope="container_originated_traffic",
                capture_mode="controlled_test",
            )
            _seed_conn(db, run_id=rid, zeek_uid=uid, dest_port=443, service="ssl", capture_scope="container_originated_traffic")
            _seed_tls(db, run_id=rid, zeek_uid=uid, server_name="api.example", capture_scope="container_originated_traffic")
        db.commit()

    r1 = svc.correlate_observations(time_window_seconds=10)
    r2 = svc.correlate_observations(time_window_seconds=10)
    assert r1["correlations"][0]["correlation_id"] == r2["correlations"][0]["correlation_id"]
    engine.dispose()

    # Reopen SQLite database (restart check)
    engine2 = create_sqlite_engine(db_path)
    try:
        sf2 = create_session_factory(engine2)
        svc2 = CorrelationService(sf2)
        listed = svc2.list_correlations(zeek_run_id="run-B")
        assert listed["total"] == 1
        item = listed["items"][0]
        assert item["browser_event_id"] == b_id
        assert item["outcome"] == "ambiguous"
        assert item["evidence_status"] == "active"
        assert item["zeek_run_id"] is None
        assert item["candidate_run_ids"] == ["run-A", "run-B"]
        assert set(item["candidate_zeek_uids"]) == {"CuidA", "CuidB"}
        assert item["candidate_count"] == 2
        assert item["candidates_truncated"] is False
        assert len(item["candidates"]) == 4
        assert {c["zeek_run_id"] for c in item["candidates"]} == {"run-A", "run-B"}
        assert {c["capture_scope"] for c in item["candidates"]} == {"container_originated_traffic"}
    finally:
        engine2.dispose()


def test_f_candidate_overflow_is_explicit_and_never_correlates(app_ctx) -> None:
    """Scenario F: >20 UIDs and >50 observation IDs disclose truncation explicitly."""
    app = app_ctx["app"]
    token = _pair_and_get_token(app_ctx)

    with app.state.session_factory() as db:
        _seed_browser_obs(db, destination_origin="https://overflow.example")
        _seed_zeek_run(db, run_id="run-ovf", capture_scope="container_originated_traffic", capture_mode="controlled_test")
        for idx in range(26):
            uid = f"Covf{idx:03d}"
            _seed_conn(db, run_id="run-ovf", zeek_uid=uid, dest_port=443, service="ssl", capture_scope="container_originated_traffic")
            _seed_tls(db, run_id="run-ovf", zeek_uid=uid, server_name="overflow.example", capture_scope="container_originated_traffic")
        db.commit()

    res = app_ctx["client"].post("/api/v1/correlations/run", headers=ext_headers(token), json={"time_window_seconds": 10})
    assert res.status_code == 200
    item = res.json()["correlations"][0]
    assert item["outcome"] == "ambiguous"
    assert item["outcome"] != "correlated"
    assert item["candidate_count"] == 26
    assert item["candidates_truncated"] is True
    assert len(item["candidate_zeek_uids"]) == 20
    assert len(item["candidate_network_event_ids"]) == 50
    assert "truncated" in item["explanation"].lower()


def test_g_h_i_deletion_and_retention_pruning_expire_verdicts_without_dangling_refs(tmp_path: Path) -> None:
    """Scenarios G, H, I: direct ZeekRun delete & 7-day retention pruning invalidate ambiguous verdicts cleanly."""
    db_path = tmp_path / "data" / "tokentrace.db"
    upgrade_database(db_path)
    engine = create_sqlite_engine(db_path)
    try:
        sf = create_session_factory(engine)
        svc = CorrelationService(sf)
        t_old = datetime(2026, 11, 25, 12, 0, 0, tzinfo=timezone.utc)
        t_recent_ingest = datetime(2026, 12, 5, 12, 0, 0, tzinfo=timezone.utc)
        t_now = datetime(2026, 12, 6, 12, 0, 0, tzinfo=timezone.utc)

        with sf() as db:
            b_direct = _seed_browser_obs(
                db,
                occurred_at="2026-12-05T12:00:00.000Z",
                destination_origin="https://directdel.example",
                ingested_at=t_recent_ingest,
            )
            _seed_zeek_run(db, run_id="run-del", capture_scope="container_originated_traffic", capture_mode="controlled_test", started_at=t_recent_ingest)
            _seed_conn(db, run_id="run-del", zeek_uid="Cdel1", occurred_at="2026-12-05T12:00:01.000Z", dest_port=443, service="ssl", capture_scope="container_originated_traffic", ingested_at=t_recent_ingest)
            _seed_tls(db, run_id="run-del", zeek_uid="Cdel1", occurred_at="2026-12-05T12:00:01.000Z", server_name="directdel.example", capture_scope="container_originated_traffic", ingested_at=t_recent_ingest)
            _seed_conn(db, run_id="run-del", zeek_uid="Cdel2", occurred_at="2026-12-05T12:00:01.500Z", dest_port=443, service="ssl", capture_scope="container_originated_traffic", ingested_at=t_recent_ingest)
            _seed_tls(db, run_id="run-del", zeek_uid="Cdel2", occurred_at="2026-12-05T12:00:01.500Z", server_name="directdel.example", capture_scope="container_originated_traffic", ingested_at=t_recent_ingest)

            # Second browser event (recent ingest) tied to 11-day-old network observations
            b_prune = _seed_browser_obs(
                db,
                occurred_at="2026-11-25T12:00:00.000Z",
                destination_origin="https://prune7d.example",
                ingested_at=t_recent_ingest,
            )
            _seed_zeek_run(db, run_id="run-oldnet", capture_scope="container_originated_traffic", capture_mode="controlled_test", started_at=t_old, stopped_at=t_old, status="STOPPED")
            _seed_conn(db, run_id="run-oldnet", zeek_uid="Cold1", occurred_at="2026-11-25T12:00:01.000Z", dest_port=443, service="ssl", capture_scope="container_originated_traffic", ingested_at=t_old)
            _seed_tls(db, run_id="run-oldnet", zeek_uid="Cold1", occurred_at="2026-11-25T12:00:01.000Z", server_name="prune7d.example", capture_scope="container_originated_traffic", ingested_at=t_old)
            _seed_conn(db, run_id="run-oldnet", zeek_uid="Cold2", occurred_at="2026-11-25T12:00:01.500Z", dest_port=443, service="ssl", capture_scope="container_originated_traffic", ingested_at=t_old)
            _seed_tls(db, run_id="run-oldnet", zeek_uid="Cold2", occurred_at="2026-11-25T12:00:01.500Z", server_name="prune7d.example", capture_scope="container_originated_traffic", ingested_at=t_old)
            db.commit()

        res = svc.correlate_observations(time_window_seconds=10)
        assert res["counts_by_outcome"] == {"ambiguous": 2}

        # G: Direct ZeekRun deletion
        with sf() as db:
            db.execute(delete(ZeekRun).where(ZeekRun.run_id == "run-del"))
            db.commit()

        # H: 7-day NetworkObservation retention pruning (run-oldnet pruned at 30d remains, but its network obs expire)
        ret = RetentionService(sf, retention_days=30, network_retention_days=7, now_fn=lambda: t_now)
        p1 = ret.prune_expired()
        assert p1["network_pruned_count"] == 4
        # Repeating prune is idempotent
        p2 = ret.prune_expired()
        assert p2["network_pruned_count"] == 0
        assert p2["correlations_expired_count"] == 0

        with sf() as db:
            assert db.scalar(select(ExposureCorrelationCandidate)) is None
            rows = list(db.scalars(select(ExposureCorrelation)).all())
            assert {r.browser_event_id for r in rows} == {b_direct, b_prune}
            for r in rows:
                assert r.outcome == "network_telemetry_unavailable"
                assert r.evidence_status == "source_expired"
                assert r.zeek_run_id is None
                assert r.candidate_count == 0
                assert r.candidate_run_ids == "[]"
                assert r.candidate_zeek_uids == "[]"
                assert r.candidate_network_event_ids == "[]"

        # I: Timeline after deletion/retention never displays ambiguous/correlated
        tl = svc.build_timeline()
        assert tl["total"] == 2
        for entry in tl["items"]:
            assert entry["correlation"]["outcome"] == "network_telemetry_unavailable"
            assert entry["correlation"]["evidence_status"] == "source_expired"
            assert entry["linked_network_observations"] == []
    finally:
        engine.dispose()


def test_j_k_timeline_bounds_pagination_and_filtered_counts(app_ctx) -> None:
    """Scenarios J & K: timeline date bounds, keyset cursor pagination, and filtered total accuracy."""
    app = app_ctx["app"]
    token = _pair_and_get_token(app_ctx)

    with app.state.session_factory() as db:
        _seed_zeek_run(db, run_id="run-ct", capture_scope="container_originated_traffic", capture_mode="controlled_test")
        _seed_zeek_run(db, run_id="run-dk", capture_scope="docker_visible_traffic", capture_mode="docker_eth0")
        _seed_browser_obs(db, occurred_at="2026-12-06T12:00:00.000Z", destination_origin="https://a.example")
        _seed_browser_obs(db, occurred_at="2026-12-06T12:05:00.000Z", destination_origin="https://b.example")
        _seed_conn(db, run_id="run-ct", zeek_uid="C1", occurred_at="2026-12-06T12:00:01.000Z", dest_port=443, service="ssl", capture_scope="container_originated_traffic")
        _seed_tls(db, run_id="run-ct", zeek_uid="C1", occurred_at="2026-12-06T12:00:01.000Z", server_name="a.example", capture_scope="container_originated_traffic")
        _seed_conn(db, run_id="run-dk", zeek_uid="C2", occurred_at="2026-12-06T12:05:01.000Z", dest_port=443, service="ssl", capture_scope="docker_visible_traffic")
        db.commit()

    assert app_ctx["client"].post("/api/v1/correlations/run", headers=ext_headers(token), json={}).status_code == 200

    # K: Filtered list/count accuracy (total must match filter, not global count)
    filtered = app_ctx["client"].get(
        "/api/v1/correlations?capture_scope=container_originated_traffic",
        headers=ext_headers(token),
    )
    assert filtered.status_code == 200
    fbody = filtered.json()
    assert fbody["total"] == len(fbody["items"]) == 1
    assert fbody["items"][0]["capture_scope"] == "container_originated_traffic"

    # J: Invalid date bounds & naive timestamps rejected with 422
    assert app_ctx["client"].get(
        "/api/v1/timeline?since=2026-12-06T12:00:00",
        headers=ext_headers(token),
    ).status_code == 422
    assert app_ctx["client"].get(
        "/api/v1/timeline?since=2026-12-06T13:00:00Z&until=2026-12-06T12:00:00Z",
        headers=ext_headers(token),
    ).status_code == 422
    assert app_ctx["client"].get(
        "/api/v1/timeline?since=2026-10-01T00:00:00Z&until=2026-12-06T00:00:00Z",
        headers=ext_headers(token),
    ).status_code == 422

    # Keyset cursor pagination across all timeline items without duplicates/gaps
    seen_ids: list[str] = []
    cursor_params = ""
    for _ in range(5):
        page = app_ctx["client"].get(f"/api/v1/timeline?limit=2{cursor_params}", headers=ext_headers(token))
        assert page.status_code == 200
        pbody = page.json()
        for item in pbody["items"]:
            seen_ids.append(item["event_id"])
        if not pbody["has_more"]:
            break
        nxt = pbody["next_cursor"]
        cursor_params = f"&cursor_occurred_at={nxt['occurred_at']}&cursor_event_id={nxt['event_id']}"
    assert len(seen_ids) == len(set(seen_ids)) == 3


def test_l_bounded_query_execution_large_fixture_and_query_plans(tmp_path: Path) -> None:
    """Scenario L: no N+1 ZeekRun queries, bounded interval caps, and index-backed EXPLAIN QUERY PLAN."""
    db_path = tmp_path / "data" / "tokentrace.db"
    upgrade_database(db_path)
    engine = create_sqlite_engine(db_path)
    try:
        sf = create_session_factory(engine)
        svc = CorrelationService(sf)
        base_dt = datetime(2026, 12, 6, 12, 0, 0, tzinfo=timezone.utc)

        with sf() as db:
            _seed_zeek_run(db, run_id="run-perf", capture_scope="container_originated_traffic", capture_mode="controlled_test")
            for i in range(60):
                b_ts = (base_dt + timedelta(seconds=i * 2)).isoformat().replace("+00:00", "Z")
                _seed_browser_obs(db, occurred_at=b_ts, destination_origin="https://perf.example")
            for j in range(2150):
                n_ts = (base_dt + timedelta(milliseconds=j * 50)).isoformat().replace("+00:00", "Z")
                _seed_conn(db, run_id="run-perf", zeek_uid=f"Cperf{j}", occurred_at=n_ts, dest_port=443, service="ssl", capture_scope="container_originated_traffic")
            db.commit()

        queries: list[str] = []

        @event.listens_for(engine, "before_cursor_execute")
        def _record_sql(_conn, _cursor, statement, _params, _ctx, _execmany):
            queries.append(statement)

        try:
            out = svc.correlate_observations(time_window_seconds=10, limit=60)
        finally:
            event.remove(engine, "before_cursor_execute", _record_sql)

        zeek_run_selects = [q for q in queries if "FROM zeek_runs" in q]
        # Loaded ONCE, not 60 times (no N+1)
        assert len(zeek_run_selects) == 1
        assert out["evaluated_count"] == 60
        assert any(c["candidates_truncated"] is True for c in out["correlations"])

        # Inspect SQLite EXPLAIN QUERY PLAN for key timeline & window queries
        with sf() as db:
            plan_net = " ".join(
                str(r)
                for r in db.execute(
                    text(
                        "EXPLAIN QUERY PLAN SELECT event_id FROM network_observations "
                        "WHERE occurred_at >= '2026-12-06' AND occurred_at <= '2026-12-07' "
                        "ORDER BY occurred_at DESC, event_id ASC LIMIT 50"
                    )
                ).all()
            )
            plan_cand = " ".join(
                str(r)
                for r in db.execute(
                    text(
                        "EXPLAIN QUERY PLAN SELECT 1 FROM exposure_correlation_candidates "
                        "WHERE network_observation_id = 'abc'"
                    )
                ).all()
            )
            assert "USING INDEX" in plan_net or "USING COVERING INDEX" in plan_net
            assert "USING INDEX" in plan_cand or "USING COVERING INDEX" in plan_cand
    finally:
        engine.dispose()


def test_m_n_o_p_contract_parity_prose_punctuation_and_zero_leak(app_ctx) -> None:
    """Scenarios M, N, O, P: strict Pydantic/Schema parity, valid prose punctuation, rejection of oversized tokens, zero-leak."""
    schema = json.loads(CORRELATION_SCHEMA_PATH.read_text(encoding="utf-8"))

    valid_payload = {
        "schema_version": "1.0",
        "correlation_id": str(uuid4()),
        "event_type": "exposure.correlation.created",
        "evaluated_at": datetime(2026, 12, 6, 17, 30, 0, tzinfo=timezone(timedelta(hours=5, minutes=30))),
        "producer": {"component": "correlation-engine", "version": "2.0.0"},
        "browser_event_id": str(uuid4()),
        "zeek_run_id": "run-parity-1",
        "outcome": "insufficient_evidence",
        "capture_scope": "container_originated_traffic",
        "provenance": {
            "rule_version": "1.0",
            "time_window_seconds": 10,
            "evidence_status": "active",
            "candidates_truncated": False,
            "matched_signals": ["destination_host:tls_sni", "time_window"],
            "unavailable_fields": ["shared_request_flow_identifier"],
            "contradictions": [],
            "candidate_count": 1,
            "candidate_run_ids": ["run-parity-1"],
            "candidate_zeek_uids": ["Cpar1"],
            "candidate_network_event_ids": [str(uuid4())],
            # N: valid explanation prose containing '#', '@', '?' MUST succeed
            "explanation": "Step #1 matched Zeek@9.0.2 host flow; why? Missing shared request token.",
        },
    }
    ev = ExposureCorrelationEvent.model_validate(valid_payload)
    jsonschema.validate(instance=ev.model_dump(mode="json"), schema=schema)

    # Naive datetime rejected in Pydantic
    naive_payload = dict(valid_payload, evaluated_at=datetime(2026, 12, 6, 12, 0, 0))
    with pytest.raises(ValidationError):
        ExposureCorrelationEvent.model_validate(naive_payload)

    # Nil / unhyphenated UUIDs rejected identically by both Pydantic and JSON Schema
    for bad_uuid in ["00000000-0000-0000-0000-000000000000", "11111111111141118111111111111111"]:
        bad_u = dict(valid_payload, browser_event_id=bad_uuid)
        with pytest.raises(ValidationError):
            ExposureCorrelationEvent.model_validate(bad_u)
        with pytest.raises(jsonschema.ValidationError):
            dumped = ev.model_dump(mode="json")
            dumped["browser_event_id"] = bad_uuid
            jsonschema.validate(instance=dumped, schema=schema)

    # O: Oversized (>64 chars) items rejected instead of silently truncated
    oversized = "x" * 65
    with pytest.raises(ValidationError):
        CorrelationProvenance(
            time_window_seconds=10,
            matched_signals=[oversized],
            candidate_count=0,
            explanation="Step #1 matched",
        )
    with pytest.raises(ValidationError):
        ExposureCorrelationEvent.model_validate(dict(valid_payload, zeek_run_id=oversized))

    # Sensitive values rejected in zeek_run_id and explanation
    jwt_val = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0b2tlbiJ9.sigpart123456"
    with pytest.raises(ValidationError):
        ExposureCorrelationEvent.model_validate(dict(valid_payload, zeek_run_id=jwt_val))
    for bad_expl in [
        jwt_val,
        "hash=" + ("a" * 64),
        "Authorization: Bearer topsecret_token_value",
        "https://collector.example/leak?token=secret",
    ]:
        with pytest.raises(ValidationError):
            CorrelationProvenance(time_window_seconds=10, candidate_count=0, explanation=bad_expl)

    # Zero-leak persistence + HTTP route check
    token = _pair_and_get_token(app_ctx)
    app = app_ctx["app"]
    with app.state.session_factory() as db:
        _seed_browser_obs(db, destination_origin="https://zleak.example")
        db.commit()
    run_res = app_ctx["client"].post("/api/v1/correlations/run", headers=ext_headers(token), json={})
    assert run_res.status_code == 200
    serialized = json.dumps(run_res.json()) + json.dumps(
        app_ctx["client"].get("/api/v1/timeline", headers=ext_headers(token)).json()
    )
    for forbidden in ["Bearer ", "eyJhbGci", "fingerprint_hmac"]:
        assert forbidden not in serialized


def test_r_migration_roundtrip_rollback_and_cli(tmp_path: Path) -> None:
    """Scenario R: Alembic upgrade/downgrade round-trip, commit rollback, and CLI correlate run/list."""
    db_path = tmp_path / "cli-data" / "data" / "tokentrace.db"
    db_path.parent.mkdir(parents=True, exist_ok=True)
    cfg = build_alembic_config(db_path)
    command.upgrade(cfg, "head")
    command.downgrade(cfg, "0003_phase4_correlations")
    command.upgrade(cfg, "head")

    engine = create_sqlite_engine(db_path)
    try:
        assert get_schema_status(engine, db_path)["upgraded"] is True
        sf = create_session_factory(engine)
        with sf() as db:
            _seed_browser_obs(db)
            db.commit()

        svc = CorrelationService(sf)
        with patch.object(ExposureCorrelationRepository, "upsert_correlation", side_effect=RuntimeError("db_boom")):
            with pytest.raises(RuntimeError):
                svc.correlate_observations()
        with sf() as db:
            assert ExposureCorrelationRepository.count(db) == 0
    finally:
        engine.dispose()

    companion_root = REPO_ROOT / "companion"
    data_dir = tmp_path / "cli-data"
    run_proc = subprocess.run(
        [sys.executable, "-m", "tokentrace", "correlate", "run", "--data-dir", str(data_dir)],
        cwd=str(companion_root),
        capture_output=True,
        text=True,
        check=True,
    )
    run_out = json.loads(run_proc.stdout)
    assert run_out["evaluated_count"] == 1
    assert run_out["counts_by_outcome"] == {"network_telemetry_unavailable": 1}

    list_proc = subprocess.run(
        [sys.executable, "-m", "tokentrace", "correlate", "list", "--data-dir", str(data_dir)],
        cwd=str(companion_root),
        capture_output=True,
        text=True,
        check=True,
    )
    list_out = json.loads(list_proc.stdout)
    assert list_out["total"] == 1
    assert list_out["items"][0]["outcome"] == "network_telemetry_unavailable"
