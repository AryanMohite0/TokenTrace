"""Phase 5 Exposure Replay Lab tests (unit, mocked failure/cleanup, session honesty, CLI, & live Docker/Zeek)."""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from fastapi.testclient import TestClient

from tokentrace.api.app import create_app
from tokentrace.application.replay_lab_service import ReplayLabService
from tokentrace.config import CompanionSettings
from tokentrace.domain.events.browser_exposure import BrowserExposureEvent
from tokentrace.domain.events.network_observation import NetworkConnectionEvent, NetworkHttpEvent
from tokentrace.infrastructure.persistence.database import (
    create_session_factory,
    create_sqlite_engine,
    upgrade_database,
)
from tokentrace.infrastructure.persistence.repositories import (
    BrowserObservationRepository,
    NetworkObservationRepository,
)
from tokentrace.infrastructure.zeek.docker_client import DockerClient, DockerCommandResult
from tokentrace.infrastructure.zeek.runner import ZeekRunnerService
from tokentrace.infrastructure.zeek.schemas import EXPECTED_ZEEK_VERSION, RunStatus

from .conftest import REPO_ROOT, MutableClock, TEST_EXTENSION_ID, ext_headers, make_valid_event


class _ReplayFakeDocker:
    def __init__(self, *, fail_replay: bool = False) -> None:
        self.fail_replay = fail_replay
        self.running = True
        self.managed_names: set[str] = set()
        self.removed_containers: list[str] = []

    def run(self, args: list[str], *, timeout: float = 15.0) -> DockerCommandResult:
        cmd = args[0]
        if cmd == "info":
            return DockerCommandResult(0, "29.9.2\n", "")
        if cmd == "image":
            return DockerCommandResult(0, "sha256:3e411089767b\n", "")
        if cmd == "ps":
            return DockerCommandResult(0, "\n".join(sorted(self.managed_names)), "")
        if cmd == "run":
            if "--rm" in args:
                return DockerCommandResult(0, f"zeek version {EXPECTED_ZEEK_VERSION}\n", "")
            # Zeek runner background container
            if "-d" in args:
                name = args[args.index("--name") + 1]
                self.managed_names.add(name)
                for idx, item in enumerate(args):
                    if item == "-v" and idx + 1 < len(args) and ":/zeek/logs:rw" in args[idx + 1]:
                        win_dir = Path(args[idx + 1].split(":/zeek/logs:rw")[0])
                        win_dir.mkdir(parents=True, exist_ok=True)
                        (win_dir / "packet_filter.log").write_text("{}\n", encoding="utf-8")
                        (win_dir / "conn.log").write_text(
                            json.dumps(
                                {
                                    "ts": 1765000050.0,
                                    "uid": "Clab1",
                                    "id.orig_h": "192.168.65.3",
                                    "id.orig_p": 49000,
                                    "id.resp_h": "93.184.216.34",
                                    "id.resp_p": 80,
                                    "proto": "tcp",
                                    "service": "http",
                                }
                            )
                            + "\n",
                            encoding="utf-8",
                        )
                        (win_dir / "http.log").write_text(
                            json.dumps(
                                {
                                    "ts": 1765000050.1,
                                    "uid": "Clab1",
                                    "host": "example.com",
                                    "method": "GET",
                                    "status_code": 200,
                                }
                            )
                            + "\n",
                            encoding="utf-8",
                        )
                self.running = True
                return DockerCommandResult(0, name + "\n", "")
            # Replay client container
            name = args[args.index("--name") + 1]
            self.managed_names.add(name)
            if self.fail_replay:
                return DockerCommandResult(1, "", "replay network failure")
            return DockerCommandResult(0, "GET 200\nPOST 200\n", "")
        if cmd == "inspect":
            return DockerCommandResult(0, f"{'true' if self.running else 'false'}|0\n", "")
        if cmd == "stop":
            self.running = False
            return DockerCommandResult(0, "", "")
        if cmd == "rm":
            name = args[-1]
            self.managed_names.discard(name)
            self.removed_containers.append(name)
            return DockerCommandResult(0, "", "")
        return DockerCommandResult(1, "", "unsupported")


def _pair(client: TestClient, code: str) -> str:
    res = client.post("/api/v1/pair", headers=ext_headers(), json={"pairing_code": code})
    assert res.status_code == 200
    return res.json()["access_token"]


def test_lab_session_api_security_validation_and_session_honesty(tmp_path: Path, upgraded_engine) -> None:
    """Mocked unit/API test: auth guards, input bounds, and session grouping never manufactures correlated."""
    clock = MutableClock()
    docker = _ReplayFakeDocker()
    settings = CompanionSettings(
        host="127.0.0.1",
        port=8765,
        extension_id=TEST_EXTENSION_ID,
        data_dir=tmp_path / "data",
    )
    app = create_app(settings, engine=upgraded_engine, docker_client=docker, now_fn=clock, issue_pairing_on_init=False)
    app.state.replay_lab_service._sleep = lambda _s: None
    code, _ = app.state.pairing_service.issue_pairing_code()
    client = TestClient(app, base_url="http://127.0.0.1:8765")
    token = _pair(client, code)

    # Auth & Origin security gates
    assert client.get("/api/v1/lab/status", headers=ext_headers()).status_code == 401
    assert client.post("/api/v1/lab/session", headers=ext_headers(), json={}).status_code == 401
    assert client.post("/api/v1/lab/replay-docker", headers=ext_headers(), json={}).status_code == 401
    bad_origin = ext_headers(token)
    bad_origin["Origin"] = "https://evil.example"
    assert client.post("/api/v1/lab/session", headers=bad_origin, json={}).status_code == 403

    # Input bounds & invalid UUID / scenario checks
    assert client.post(
        "/api/v1/lab/session",
        headers=ext_headers(token),
        json={"lab_session_id": "00000000-0000-0000-0000-000000000000"},
    ).status_code == 422
    assert client.post(
        "/api/v1/lab/replay-docker",
        headers=ext_headers(token),
        json={"scenario": "rm -rf /", "duration_seconds": 30},
    ).status_code == 422
    assert client.post(
        "/api/v1/lab/replay-docker",
        headers=ext_headers(token),
        json={"scenario": "http_get", "duration_seconds": 999},
    ).status_code == 422

    # Start Track A + Track B session, ingest loopback browser event, run Track B replay
    session_uuid = str(uuid4())
    sess_res = client.post(
        "/api/v1/lab/session",
        headers=ext_headers(token),
        json={"lab_session_id": session_uuid},
    )
    assert sess_res.status_code == 200
    assert sess_res.json()["lab_session"]["lab_session_id"] == session_uuid

    loopback_ev = make_valid_event(
        occurred_at="2026-12-06T12:00:00.000Z",
        source_origin="http://127.0.0.1:4173",
        destination_origin="http://127.0.0.1:4174",
        request_method="POST",
    )
    assert client.post(
        "/api/v1/browser-observations/batch",
        headers=ext_headers(token),
        json={"events": [loopback_ev]},
    ).status_code == 200

    replay_res = client.post(
        "/api/v1/lab/replay-docker",
        headers=ext_headers(token),
        json={"lab_session_id": session_uuid, "scenario": "http_get_post_dns", "duration_seconds": 20},
    )
    assert replay_res.status_code == 200
    rbody = replay_res.json()
    assert rbody["lab_session"]["lab_session_id"] == session_uuid
    assert rbody["lab_session"]["track_b_observations"] == 2
    assert rbody["lingering_containers"] == []

    # Correlation MUST NOT promote shared session / loopback + Docker traffic to correlated
    corr_res = client.post("/api/v1/correlations/run", headers=ext_headers(token), json={"time_window_seconds": 10})
    assert corr_res.status_code == 200
    assert corr_res.json()["counts_by_outcome"].get("correlated", 0) == 0

    # Investigation timeline displays both independent streams cleanly
    tl = client.get("/api/v1/timeline", headers=ext_headers(token)).json()
    entry_types = {item["entry_type"] for item in tl["items"]}
    assert entry_types == {"browser_exposure", "network_observation"}
    assert tl["lab_investigation"]["evidence_availability"]["cross_source_correlation_verified"] is False
    assert tl["lab_investigation"]["evidence_availability"]["browser_observations_count"] == 1
    assert tl["lab_investigation"]["evidence_availability"]["network_observations_count"] == 2


def test_lab_cleanup_on_failure_and_persistence_across_restart(tmp_path: Path) -> None:
    """Mocked integration test: replay failure triggers container/log cleanup and state survives DB restart."""
    data_dir = tmp_path / "lab-fail"
    db_path = data_dir / "data" / "tokentrace.db"
    upgrade_database(db_path)
    engine = create_sqlite_engine(db_path)
    sf = create_session_factory(engine)
    docker = _ReplayFakeDocker(fail_replay=True)
    runner = ZeekRunnerService(sf, data_dir=data_dir, docker_client=docker, sleep_fn=lambda _s: None)
    lab = ReplayLabService(sf, runner, docker_client=docker, sleep_fn=lambda _s: None)

    session_uuid = str(uuid4())
    try:
        lab.run_docker_replay(lab_session_id=session_uuid, scenario="http_get", duration_seconds=15)
        raise AssertionError("Expected docker_replay_request_failed")
    except Exception as exc:
        assert getattr(exc, "code", "") == "docker_replay_request_failed"

    # Both Zeek and replay containers cleaned up despite failure
    assert docker.managed_names == set()
    assert len(docker.removed_containers) >= 2
    engine.dispose()

    # Reopen SQLite and verify degraded session state survived cleanly without secrets
    engine2 = create_sqlite_engine(db_path)
    try:
        sf2 = create_session_factory(engine2)
        runner2 = ZeekRunnerService(sf2, data_dir=data_dir, docker_client=docker, sleep_fn=lambda _s: None)
        lab2 = ReplayLabService(sf2, runner2, docker_client=docker, sleep_fn=lambda _s: None)
        status = lab2.get_status()
        assert status["lab_session"]["lab_session_id"] == session_uuid
        assert status["lab_session"]["status"] == "degraded"
        assert status["lab_session"]["error_code"] == "docker_replay_request_failed"
        assert status["lingering_containers"] == []
    finally:
        engine2.dispose()


def test_live_docker_track_b_replay_cli_and_zero_leak_cleanup(tmp_path: Path) -> None:
    """Live Docker + Zeek 9.0.2 Track B replay test: executes real Docker traffic, parses Zeek logs, and cleans up."""
    docker = DockerClient()
    pre_containers = docker.run(["ps", "-a", "--filter", "label=tokentrace.managed=true", "--format", "{{.Names}}"]).stdout.strip()
    assert pre_containers == ""

    data_dir = tmp_path / "live-track-b"
    db_path = data_dir / "data" / "tokentrace.db"
    upgrade_database(db_path)
    engine = create_sqlite_engine(db_path)
    try:
        sf = create_session_factory(engine)
        runner = ZeekRunnerService(sf, data_dir=data_dir, docker_client=docker)
        lab = ReplayLabService(sf, runner, docker_client=docker)
        sess_uuid = str(uuid4())
        result = lab.run_docker_replay(lab_session_id=sess_uuid, scenario="http_get_post_dns", duration_seconds=30)

        assert result["lab_session"]["lab_session_id"] == sess_uuid
        assert result["lab_session"]["status"] == "completed"
        assert result["lab_session"]["track_b_observations"] > 0
        run_id = result["lab_session"]["zeek_run_id"]
        assert run_id is not None

        with sf() as db:
            rows = NetworkObservationRepository.list_recent(db, run_id=run_id, limit=200)
            event_types = {r.event_type for r in rows}
            http_hosts = {r.hostname for r in rows if r.event_type == "network.http.observed"}
            assert "network.connection.observed" in event_types
            assert "network.http.observed" in event_types
            assert "example.com" in http_hosts
            # Confirm zero raw URI/secret fields and raw logs were pruned
            log_dir = data_dir / "zeek" / "runs" / run_id / "logs"
            if log_dir.exists():
                remaining_logs = [p.name for p in log_dir.glob("*.log") if p.name in {"conn.log", "http.log", "dns.log"}]
                assert remaining_logs == []
            for r in rows:
                assert "uri" not in json.loads(r.sanitized_payload)

        # CLI lab status & lab cleanup verification
        companion_root = REPO_ROOT / "companion"
        st_proc = subprocess.run(
            [sys.executable, "-m", "tokentrace", "lab", "status", "--data-dir", str(data_dir)],
            cwd=str(companion_root),
            capture_output=True,
            text=True,
            check=True,
        )
        st_out = json.loads(st_proc.stdout)
        assert st_out["lab_session"]["lab_session_id"] == sess_uuid
        assert st_out["lingering_containers"] == []

        cl_proc = subprocess.run(
            [sys.executable, "-m", "tokentrace", "lab", "cleanup", "--data-dir", str(data_dir)],
            cwd=str(companion_root),
            capture_output=True,
            text=True,
            check=True,
        )
        cl_out = json.loads(cl_proc.stdout)
        assert cl_out["lingering_containers"] == []
    finally:
        engine.dispose()

    post_containers = docker.run(["ps", "-a", "--filter", "label=tokentrace.managed=true", "--format", "{{.Names}}"]).stdout.strip()
    assert post_containers == ""

