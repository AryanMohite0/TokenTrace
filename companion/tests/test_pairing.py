"""Tests A, B, and F: Python environment, app startup, and pairing lifecycle."""

from __future__ import annotations

import importlib.metadata
import sys

from sqlalchemy import select

from tests.conftest import TEST_EXTENSION_ID, ext_headers
from tokentrace.infrastructure.persistence.models import PairingSession


def test_a_python_environment_and_dependencies() -> None:
    assert sys.version_info >= (3, 12)
    for pkg in ("fastapi", "uvicorn", "pydantic", "sqlalchemy", "alembic", "pytest", "httpx", "jsonschema"):
        version = importlib.metadata.version(pkg)
        assert version


def test_b_application_startup_and_safe_health(app_ctx) -> None:
    client = app_ctx["client"]
    res = client.get("/api/v1/health", headers={"Host": "127.0.0.1:8765"})
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "ok"
    assert body["database_ready"] is True
    assert body["pairing_available"] is True
    assert body["extension_paired"] is False
    # Never expose pairing codes, tokens, or DB paths in /health
    serialized = str(body)
    assert app_ctx["code"] not in serialized
    assert "tokentrace.db" not in serialized
    assert "AppData" not in serialized

    caps = client.get("/api/v1/capabilities", headers={"Host": "127.0.0.1:8765"})
    assert caps.status_code == 200
    assert caps.json()["features"] == {
        "browser_ingestion": True,
        "zeek_network": True,
        "correlation": True,
        "gemini": False,
    }

    # Interactive docs disabled by default
    assert client.get("/docs", headers={"Host": "127.0.0.1:8765"}).status_code == 404
    assert client.get("/openapi.json", headers={"Host": "127.0.0.1:8765"}).status_code == 404


def test_f_pairing_code_lifecycle(app_ctx) -> None:
    client = app_ctx["client"]
    app = app_ctx["app"]
    clock = app_ctx["clock"]
    code = app_ctx["code"]

    # Extension origin mismatch rejected
    wrong_origin_headers = {
        "Host": "127.0.0.1:8765",
        "Origin": "chrome-extension://" + "b" * 32,
        "X-TokenTrace-Client": "tokentrace-extension/2.0.0",
    }
    assert client.post("/api/v1/pair", headers=wrong_origin_headers, json={"pairing_code": code}).status_code == 403

    # Invalid pairing attempts (4 bad attempts leave 1 remaining, 5th locks challenge)
    for _ in range(4):
        bad = client.post("/api/v1/pair", headers=ext_headers(), json={"pairing_code": "ZZZZ-ZZZZ"})
        assert bad.status_code == 401
    locked = client.post("/api/v1/pair", headers=ext_headers(), json={"pairing_code": "ZZZZ-ZZZZ"})
    assert locked.status_code == 429

    # Even valid old code fails once locked
    after_lock = client.post("/api/v1/pair", headers=ext_headers(), json={"pairing_code": code})
    assert after_lock.status_code in {409, 429}

    # Issue new code and test expiry (> 180s)
    expired_code, _ = app.state.pairing_service.issue_pairing_code()
    clock.advance(seconds=181)
    exp_res = client.post("/api/v1/pair", headers=ext_headers(), json={"pairing_code": expired_code})
    assert exp_res.status_code == 400
    assert exp_res.json()["errorCode"] == "pairing_expired"

    # Issue fresh code, normalize lowercase/no-hyphen, consume once, then reject replay
    fresh_code, _ = app.state.pairing_service.issue_pairing_code()
    normalized_submission = fresh_code.replace("-", "").lower()
    ok = client.post("/api/v1/pair", headers=ext_headers(), json={"pairing_code": normalized_submission})
    assert ok.status_code == 200
    token = ok.json()["access_token"]
    assert len(token) >= 32

    replay = client.post("/api/v1/pair", headers=ext_headers(), json={"pairing_code": fresh_code})
    assert replay.status_code == 409

    # Pairing code must not exist in SQLite; session stores digest only
    with app.state.session_factory() as db:
        rows = list(db.scalars(select(PairingSession)).all())
        assert len(rows) == 1
        assert rows[0].extension_id == TEST_EXTENSION_ID
        assert rows[0].token_digest != token
        assert len(rows[0].token_digest) == 64

