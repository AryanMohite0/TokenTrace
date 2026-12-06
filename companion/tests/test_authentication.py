"""Test G: Bearer session token lifecycle and digest-only storage."""

from __future__ import annotations

import logging

from sqlalchemy import select

from tests.conftest import ext_headers, pair_and_get_token
from tokentrace.application.pairing_service import hash_bearer_token
from tokentrace.infrastructure.persistence.models import PairingSession


def test_g_token_lifecycle_and_no_leakage(app_ctx, caplog) -> None:
    client = app_ctx["client"]
    app = app_ctx["app"]
    clock = app_ctx["clock"]

    with caplog.at_level(logging.DEBUG):
        token = pair_and_get_token(client, app_ctx["code"])

        # Missing & invalid tokens rejected
        assert client.get("/api/v1/companion/status", headers=ext_headers()).status_code == 401
        assert client.get("/api/v1/companion/status", headers=ext_headers("bad-token")).status_code == 401
        assert client.get(
            "/api/v1/companion/status",
            headers={**ext_headers(), "Authorization": "Basic dXNlcjpwYXNz"},
        ).status_code == 401

        # Valid token succeeds
        ok_res = client.get("/api/v1/companion/status", headers=ext_headers(token))
        assert ok_res.status_code == 200
        assert ok_res.json()["paired"] is True
        assert token not in ok_res.text

        # DB stores SHA-256 digest only
        with app.state.session_factory() as db:
            row = db.scalar(select(PairingSession))
            assert row is not None
            assert row.token_digest == hash_bearer_token(token)
            assert row.token_digest != token

        # Revocation invalidates session immediately
        rev = client.post("/api/v1/pairing/revoke", headers=ext_headers(token))
        assert rev.status_code == 200
        assert rev.json()["revoked"] is True
        assert client.get("/api/v1/companion/status", headers=ext_headers(token)).status_code == 401

        # Issue second session and test 8-hour expiry
        code2, _ = app.state.pairing_service.issue_pairing_code()
        token2 = pair_and_get_token(client, code2)
        assert client.get("/api/v1/companion/status", headers=ext_headers(token2)).status_code == 200
        clock.advance(seconds=8 * 60 * 60 + 5)
        assert client.get("/api/v1/companion/status", headers=ext_headers(token2)).status_code == 401

    assert token not in caplog.text
    assert token2 not in caplog.text
    assert app_ctx["code"] not in caplog.text

