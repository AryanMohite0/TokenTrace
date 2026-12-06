"""Tests L, N, and O: Zeek runner lifecycle, FastAPI sensor routes, and Personal Mode independence."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from tests.conftest import MutableClock, TEST_EXTENSION_ID, ext_headers, make_valid_event, pair_and_get_token
from tokentrace.api.app import create_app
from tokentrace.config import CompanionSettings
from tokentrace.infrastructure.zeek.docker_client import DockerCommandResult
from tokentrace.infrastructure.zeek.schemas import EXPECTED_ZEEK_VERSION, RunStatus, SensorState


class LifecycleFakeDocker:
    def __init__(self) -> None:
        self.running = True
        self.exit_code = 0
        self.docker_available = True
        self.removed_containers: list[str] = []

    def run(self, args: list[str], *, timeout: float = 15.0) -> DockerCommandResult:
        if not self.docker_available:
            raise FileNotFoundError("docker missing")
        cmd = args[0]
        if cmd == "info":
            return DockerCommandResult(0, "29.9.2\n", "")
        if cmd == "image":
            return DockerCommandResult(0, "sha256:3e411089767b\n", "")
        if cmd == "run":
            if "--rm" in args:
                return DockerCommandResult(0, f"zeek version {EXPECTED_ZEEK_VERSION}\n", "")
            # Simulate writing startup log + HTTP log into mounted Windows dir
            for idx, item in enumerate(args):
                if item == "-v" and idx + 1 < len(args) and ":/zeek/logs:rw" in args[idx + 1]:
                    win_dir = Path(args[idx + 1].split(":/zeek/logs:rw")[0])
                    win_dir.mkdir(parents=True, exist_ok=True)
                    (win_dir / "packet_filter.log").write_text("{}\n", encoding="utf-8")
                    (win_dir / "http.log").write_text(
                        json.dumps(
                            {
                                "ts": 1765000050.0,
                                "uid": "Cfake1",
                                "host": "collector.example",
                                "method": "POST",
                                "status_code": 204,
                            }
                        )
                        + "\n",
                        encoding="utf-8",
                    )
            self.running = True
            self.exit_code = 0
            return DockerCommandResult(0, "container-123\n", "")
        if cmd == "inspect":
            return DockerCommandResult(0, f"{'true' if self.running else 'false'}|{self.exit_code}\n", "")
        if cmd == "stop":
            self.running = False
            self.exit_code = 0
            return DockerCommandResult(0, "", "")
        if cmd == "rm":
            self.removed_containers.append(args[-1])
            return DockerCommandResult(0, "", "")
        return DockerCommandResult(1, "", "unsupported")


def test_l_n_o_runner_lifecycle_api_routes_and_offline_docker_resilience(tmp_path: Path, upgraded_engine) -> None:
    clock = MutableClock()
    docker = LifecycleFakeDocker()
    settings = CompanionSettings(
        host="127.0.0.1",
        port=8765,
        extension_id=TEST_EXTENSION_ID,
        data_dir=tmp_path / "data",
    )
    app = create_app(settings, engine=upgraded_engine, docker_client=docker, now_fn=clock, issue_pairing_on_init=False)
    code, _ = app.state.pairing_service.issue_pairing_code()
    client = TestClient(app, base_url="http://127.0.0.1:8765")
    token = pair_and_get_token(client, code)

    # Unauthenticated access rejected
    assert client.get("/api/v1/network-sensor/status", headers=ext_headers()).status_code == 401

    # Invalid interface rejected by allowlist
    bad_start = client.post(
        "/api/v1/network-sensor/start",
        headers=ext_headers(token),
        json={"interface": "wlan0"},
    )
    assert bad_start.status_code == 422

    # Start -> Running -> ingest via status -> cannot start 2nd concurrent container
    started = client.post(
        "/api/v1/network-sensor/start",
        headers=ext_headers(token),
        json={"interface": "eth0", "capture_mode": "docker_eth0", "duration_seconds": 180},
    )
    assert started.status_code == 200
    run_id = started.json()["run_id"]
    assert started.json()["status"] == RunStatus.RUNNING.value

    conflict = client.post(
        "/api/v1/network-sensor/start",
        headers=ext_headers(token),
        json={"interface": "eth0"},
    )
    assert conflict.status_code == 409

    status = client.get("/api/v1/network-sensor/status", headers=ext_headers(token))
    assert status.status_code == 200
    assert status.json()["sensor_state"] == SensorState.RUNNING.value
    assert status.json()["total_observations"] == 1

    # Query sanitized network observations
    obs = client.get("/api/v1/network-observations", headers=ext_headers(token))
    assert obs.status_code == 200
    assert obs.json()["total"] == 1
    assert obs.json()["items"][0]["hostname"] == "collector.example"

    # Stop -> raw log pruned after commit + container removed
    stopped = client.post("/api/v1/network-sensor/stop", headers=ext_headers(token), json={"run_id": run_id})
    assert stopped.status_code == 200
    assert stopped.json()["status"] == RunStatus.STOPPED.value
    assert len(docker.removed_containers) == 1
    assert not (settings.data_dir / "zeek" / "runs" / run_id / "logs" / "http.log").exists()

    # Unexpected container exit -> status reports DEGRADED, never misleading RUNNING!
    started2 = client.post("/api/v1/network-sensor/start", headers=ext_headers(token), json={"interface": "eth0"})
    assert started2.status_code == 200
    run2 = started2.json()["run_id"]
    docker.running = False
    docker.exit_code = 137
    status2 = client.get(f"/api/v1/network-sensor/runs/{run2}", headers=ext_headers(token))
    assert status2.status_code == 200
    assert status2.json()["status"] == RunStatus.DEGRADED.value

    # Test O: Docker unavailable -> sensor reports UNAVAILABLE while Phase 2 browser ingestion keeps working!
    docker.docker_available = False
    unavail = client.get("/api/v1/network-sensor/status", headers=ext_headers(token))
    assert unavail.status_code == 200
    assert unavail.json()["sensor_state"] == SensorState.UNAVAILABLE.value

    browser_res = client.post(
        "/api/v1/browser-observations/batch",
        headers=ext_headers(token),
        json={"events": [make_valid_event()]},
    )
    assert browser_res.status_code == 200

