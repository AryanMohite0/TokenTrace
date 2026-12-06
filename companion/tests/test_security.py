"""Tests C, D, and O: Loopback-only binding, Host validation, and privacy zero-leak checks."""

from __future__ import annotations

import logging
from pathlib import Path

import pytest
from sqlalchemy import select

from tests.conftest import TEST_EXTENSION_ID, ext_headers, make_valid_event, pair_and_get_token
from tokentrace.cli.main import main as cli_main
from tokentrace.config import CompanionSettings
from tokentrace.infrastructure.persistence.models import (
    BrowserObservation,
    CompanionMetadata,
    PairingSession,
)


def test_c_loopback_only_binding_enforcement(tmp_path: Path) -> None:
    for bad_host in ("0.0.0.0", "::", "localhost", "192.168.1.50", "evil.example"):
        with pytest.raises(ValueError, match="non-loopback"):
            CompanionSettings(
                host=bad_host,
                port=8765,
                extension_id=TEST_EXTENSION_ID,
                data_dir=tmp_path,
            )

    exit_code = cli_main(
        [
            "companion",
            "start",
            "--host",
            "0.0.0.0",
            "--extension-id",
            TEST_EXTENSION_ID,
            "--data-dir",
            str(tmp_path),
        ]
    )
    assert exit_code == 2


def test_d_host_header_validation(app_ctx) -> None:
    client = app_ctx["client"]
    for bad_host in (
        "localhost:8765",
        "127.0.0.1:9999",
        "127.0.0.1",
        "evil.example:8765",
        "192.168.1.10:8765",
        "[::1]:8765",
    ):
        res = client.get("/api/v1/health", headers={"Host": bad_host})
        assert res.status_code == 403, f"Expected Host rejection for {bad_host}"
        assert res.json()["errorCode"] == "invalid_host"


def test_o_privacy_no_secret_sentinels_in_sqlite_responses_or_logs(app_ctx, caplog) -> None:
    client = app_ctx["client"]
    app = app_ctx["app"]
    token = pair_and_get_token(client, app_ctx["code"])

    sentinel_cred = "tt-sentinel-raw-secret-token-99112233"
    sentinel_hmac = "f0e1d2c3b4a5968778695a4b3c2d1e0f00112233445566778899aabbccddeeff"
    sentinel_cookie = "session_cookie_val=secret_cookie_887766"
    sentinel_query = "?secret_param=" + sentinel_cred
    sentinel_body = f'{{"token":"{sentinel_cred}"}}'

    with caplog.at_level(logging.DEBUG):
        # Submit an event containing forbidden fields + sentinel values -> must be rejected cleanly
        bad_event = make_valid_event()
        bad_event["payload"]["candidate_label"] = sentinel_cred
        bad_event["payload"]["fingerprint"] = sentinel_hmac
        bad_event["payload"]["source_origin"] = f"https://app.example/path{sentinel_query}"
        bad_event["raw_cookie"] = sentinel_cookie
        bad_event["request_body"] = sentinel_body

        bad_res = client.post(
            "/api/v1/browser-observations/batch",
            headers=ext_headers(token),
            json={"events": [bad_event]},
        )
        assert bad_res.status_code == 422

        # Submit a valid event alongside a forbidden extra field attempt
        good_event = make_valid_event()
        good_res = client.post(
            "/api/v1/browser-observations/batch",
            headers=ext_headers(token),
            json={"events": [good_event]},
        )
        assert good_res.status_code == 200

        obs_res = client.get("/api/v1/browser-observations", headers=ext_headers(token))
        assert obs_res.status_code == 200

    with app.state.session_factory() as db:
        obs_rows = [r.__dict__ for r in db.scalars(select(BrowserObservation)).all()]
        sess_rows = [r.__dict__ for r in db.scalars(select(PairingSession)).all()]
        meta_rows = [r.__dict__ for r in db.scalars(select(CompanionMetadata)).all()]

    combined = "\n".join(
        [
            bad_res.text,
            good_res.text,
            obs_res.text,
            caplog.text,
            repr(obs_rows),
            repr(sess_rows),
            repr(meta_rows),
        ]
    )
    for sentinel in (sentinel_cred, sentinel_hmac, sentinel_cookie, sentinel_query, sentinel_body, token):
        assert sentinel not in combined

