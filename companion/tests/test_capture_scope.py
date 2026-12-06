"""Tests C, D, E, F, and P: Live Docker Desktop + Zeek 9.0.2 capture, scope honesty, and PrivacyLENS isolation."""

from __future__ import annotations

import json
import time
import urllib.request
from pathlib import Path

from tokentrace.config import CompanionSettings
from tokentrace.infrastructure.persistence.database import create_session_factory, create_sqlite_engine, upgrade_database
from tokentrace.infrastructure.persistence.repositories import NetworkObservationRepository
from tokentrace.infrastructure.zeek.docker_client import DockerClient
from tokentrace.infrastructure.zeek.runner import ZeekRunnerService
from tokentrace.infrastructure.zeek.schemas import (
    CaptureScope,
    NetworkCorrelationStatus,
    PINNED_ZEEK_IMAGE,
    RunStatus,
)


def test_c_d_e_f_p_live_docker_zeek_capture_and_scope_honesty(tmp_path: Path) -> None:
    docker = DockerClient()
    pre_containers = docker.run(["ps", "-a", "--format", "{{.Names}}|{{.Status}}"]).stdout

    settings = CompanionSettings(
        host="127.0.0.1",
        port=8765,
        extension_id="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        data_dir=tmp_path / "live-zeek",
    )
    upgrade_database(settings.db_path)
    engine = create_sqlite_engine(settings.db_path)
    sf = create_session_factory(engine)
    runner = ZeekRunnerService(sf, data_dir=settings.data_dir, docker_client=docker)

    run_id = None
    try:
        # Tests C & D: Start real TokenTrace Zeek container writing into Windows run directory
        started = runner.start_run(interface="eth0", capture_mode="docker_eth0", duration_seconds=60)
        run_id = started["run_id"]
        assert started["status"] == RunStatus.RUNNING.value
        assert started["capture_scope"] == CaptureScope.DOCKER_VISIBLE_TRAFFIC.value

        log_dir = settings.data_dir / "zeek" / "runs" / run_id / "logs"
        assert log_dir.exists()

        # Test E: Container-originated HTTP traffic is visible on Docker eth0
        traffic_res = docker.run(
            [
                "run",
                "--rm",
                "--network",
                "host",
                PINNED_ZEEK_IMAGE,
                "python3",
                "-c",
                "import urllib.request; print(urllib.request.urlopen('http://example.com/', timeout=10).status)",
            ],
            timeout=25.0,
        )
        assert traffic_res.returncode == 0, traffic_res.stderr
        assert "200" in traffic_res.stdout

        # Test F: Unrouted Windows-host HTTP request to a distinct host (neverssl.com / 1.1.1.1) or distinct path;
        # verify capture scope remains explicitly bounded and never claims Windows NIC traffic is observed.
        try:
            with urllib.request.urlopen("http://neverssl.com/", timeout=8) as resp:
                _ = resp.status
        except Exception:
            pass

        # Allow Zeek a brief flush window, then stop cleanly (triggers final log ingestion + container removal)
        time.sleep(2.5)
        stopped = runner.stop_run(run_id=run_id, prune_raw_logs=True)
        assert stopped["status"] == RunStatus.STOPPED.value
        assert stopped["capture_scope"] == CaptureScope.DOCKER_VISIBLE_TRAFFIC.value

        # Verify normalized SQLite observations captured container HTTP traffic to example.com
        with sf() as db:
            rows = NetworkObservationRepository.list_recent(db, run_id=run_id, limit=200)
            assert len(rows) > 0
            http_hosts = {r.hostname for r in rows if r.event_type == "network.http.observed"}
            assert "example.com" in http_hosts
            assert "neverssl.com" not in http_hosts
            # Confirm zero raw URI/secrets stored
            for r in rows:
                payload = json.loads(r.sanitized_payload)
                assert "uri" not in payload
                assert "cookie" not in payload
                assert r.capture_scope == CaptureScope.DOCKER_VISIBLE_TRAFFIC.value

        # Explicit scope enum exists for outside-scope browser observations without faking correlation
        assert NetworkCorrelationStatus.TRAFFIC_OUTSIDE_DOCKER_CAPTURE_SCOPE.value == "traffic_outside_docker_capture_scope"

        # Test P: Verify TokenTrace container was cleaned up and unrelated host containers were untouched
        post_containers = docker.run(["ps", "-a", "--format", "{{.Names}}|{{.Status}}"]).stdout
        assert f"tokentrace-zeek-{run_id}" not in post_containers
        for line in pre_containers.splitlines():
            name = line.split("|", 1)[0]
            if name and not name.startswith("tokentrace-zeek-"):
                assert name in post_containers
    finally:
        if run_id:
            try:
                docker.run(["rm", "-f", f"tokentrace-zeek-{run_id}"], timeout=10.0)
            except Exception:
                pass
        engine.dispose()

