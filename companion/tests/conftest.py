"""Shared pytest fixtures for TokenTrace Companion Phase 2 tests."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from tokentrace.api.app import create_app
from tokentrace.config import CompanionSettings
from tokentrace.infrastructure.persistence.database import create_sqlite_engine, upgrade_database

TEST_EXTENSION_ID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
TEST_EXTENSION_ORIGIN = f"chrome-extension://{TEST_EXTENSION_ID}"
TEST_CLIENT_HEADER = "tokentrace-extension/2.0.0"
REPO_ROOT = Path(__file__).resolve().parents[2]
SHARED_SCHEMA_PATH = REPO_ROOT / "shared" / "contracts" / "browser-exposure.v1.schema.json"


class MutableClock:
    def __init__(self, initial: datetime | None = None) -> None:
        self.current = initial or datetime(2026, 12, 6, 12, 0, 0, tzinfo=timezone.utc)

    def __call__(self) -> datetime:
        return self.current

    def advance(self, seconds: int = 0, days: int = 0) -> datetime:
        self.current = self.current + timedelta(seconds=seconds, days=days)
        return self.current


def make_valid_event(
    *,
    event_id: str | None = None,
    occurred_at: str = "2026-12-06T12:00:00.000Z",
    source_origin: str = "https://app.example",
    destination_origin: str = "https://collector.example",
    request_method: str = "POST",
    candidate_source: str = "localStorage",
    candidate_kind: str = "auth_named",
    candidate_label: str = "access_token",
    match_type: str = "exact_hmac_fingerprint",
) -> dict[str, object]:
    return {
        "schema_version": "1.0",
        "event_id": event_id or str(uuid4()),
        "event_type": "browser.exposure.observed",
        "occurred_at": occurred_at,
        "producer": {"component": "chrome-extension", "version": "2.0.0"},
        "payload": {
            "source_origin": source_origin,
            "destination_origin": destination_origin,
            "request_method": request_method,
            "candidate_source": candidate_source,
            "candidate_kind": candidate_kind,
            "candidate_label": candidate_label,
            "match_type": match_type,
        },
    }


def ext_headers(token: str | None = None) -> dict[str, str]:
    headers = {
        "Host": "127.0.0.1:8765",
        "Origin": TEST_EXTENSION_ORIGIN,
        "X-TokenTrace-Client": TEST_CLIENT_HEADER,
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


@pytest.fixture()
def clock() -> MutableClock:
    return MutableClock()


@pytest.fixture()
def settings(tmp_path: Path) -> CompanionSettings:
    return CompanionSettings(
        host="127.0.0.1",
        port=8765,
        extension_id=TEST_EXTENSION_ID,
        data_dir=tmp_path / "tokentrace-data",
    )


@pytest.fixture()
def upgraded_engine(settings: CompanionSettings):
    upgrade_database(settings.db_path)
    engine = create_sqlite_engine(settings.db_path)
    try:
        yield engine
    finally:
        engine.dispose()


@pytest.fixture()
def app_ctx(settings: CompanionSettings, upgraded_engine, clock: MutableClock):
    app = create_app(settings, engine=upgraded_engine, now_fn=clock, issue_pairing_on_init=False)
    code, _expires = app.state.pairing_service.issue_pairing_code()
    client = TestClient(app, base_url="http://127.0.0.1:8765")
    return {"app": app, "client": client, "code": code, "clock": clock, "settings": settings}


def pair_and_get_token(client: TestClient, code: str) -> str:
    res = client.post(
        "/api/v1/pair",
        headers=ext_headers(),
        json={"pairing_code": code},
    )
    assert res.status_code == 200, res.text
    return res.json()["access_token"]

