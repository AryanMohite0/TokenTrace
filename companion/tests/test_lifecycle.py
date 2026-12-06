"""Test Q: Real loopback Uvicorn HTTP server integration test."""

from __future__ import annotations

import socket
import threading
import time
from pathlib import Path

import httpx
import uvicorn

from tests.conftest import TEST_CLIENT_HEADER, TEST_EXTENSION_ID, TEST_EXTENSION_ORIGIN, make_valid_event
from tokentrace.api.app import create_app
from tokentrace.config import CompanionSettings
from tokentrace.infrastructure.persistence.database import create_sqlite_engine, upgrade_database


def _free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def test_q_real_loopback_uvicorn_http_lifecycle(tmp_path: Path) -> None:
    port = _free_loopback_port()
    settings = CompanionSettings(
        host="127.0.0.1",
        port=port,
        extension_id=TEST_EXTENSION_ID,
        data_dir=tmp_path / "live-companion",
    )
    upgrade_database(settings.db_path)
    engine = create_sqlite_engine(settings.db_path)
    app = create_app(settings, engine=engine, issue_pairing_on_init=False)
    pairing_code, _ = app.state.pairing_service.issue_pairing_code()

    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error", access_log=False)
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    base_url = f"http://127.0.0.1:{port}"
    try:
        for _ in range(50):
            if server.started:
                break
            time.sleep(0.05)
        assert server.started

        with httpx.Client(base_url=base_url, timeout=5.0) as client:
            # 1. Health & capabilities
            health = client.get("/api/v1/health")
            assert health.status_code == 200
            assert health.json()["database_ready"] is True

            # 2. CORS preflight
            pre = client.options(
                "/api/v1/browser-observations/batch",
                headers={
                    "Origin": TEST_EXTENSION_ORIGIN,
                    "Access-Control-Request-Method": "POST",
                    "Access-Control-Request-Headers": "Authorization, Content-Type, X-TokenTrace-Client",
                },
            )
            assert pre.status_code == 200
            assert pre.headers["access-control-allow-origin"] == TEST_EXTENSION_ORIGIN

            # 3. Pair over real HTTP
            ext_hdrs = {
                "Origin": TEST_EXTENSION_ORIGIN,
                "X-TokenTrace-Client": TEST_CLIENT_HEADER,
            }
            pair_res = client.post("/api/v1/pair", headers=ext_hdrs, json={"pairing_code": pairing_code})
            assert pair_res.status_code == 200
            token = pair_res.json()["access_token"]
            auth_hdrs = {**ext_hdrs, "Authorization": f"Bearer {token}"}

            # 4. Ingest batch over real HTTP
            evt = make_valid_event()
            batch_res = client.post(
                "/api/v1/browser-observations/batch",
                headers=auth_hdrs,
                json={"events": [evt]},
            )
            assert batch_res.status_code == 200
            assert batch_res.json()["acceptedEventIds"] == [evt["event_id"]]

            # 5. Oversized chunked HTTP stream rejected with 413
            def chunked_big():
                yield b'{"events":["'
                for _ in range(30):
                    yield b"b" * 10240
                yield b'"]}'

            big_res = client.post(
                "/api/v1/browser-observations/batch",
                headers={**auth_hdrs, "Content-Type": "application/json"},
                content=chunked_big(),
            )
            assert big_res.status_code == 413

            # 6. Read observations, status, retention, then revoke
            obs = client.get("/api/v1/browser-observations", headers=auth_hdrs)
            assert obs.status_code == 200
            assert obs.json()["total"] == 1

            status = client.get("/api/v1/companion/status", headers=auth_hdrs)
            assert status.status_code == 200
            assert status.json()["observation_count"] == 1

            retention = client.get("/api/v1/retention", headers=auth_hdrs)
            assert retention.status_code == 200
            assert retention.json()["browser_observation_retention_days"] == 30

            revoke = client.post("/api/v1/pairing/revoke", headers=auth_hdrs)
            assert revoke.status_code == 200
            assert client.get("/api/v1/companion/status", headers=auth_hdrs).status_code == 401
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)
        engine.dispose()

