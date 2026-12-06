"""Tests J, K, and L: Idempotency, partial batch acceptance, and durable commit acknowledgements."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.exc import OperationalError

from tests.conftest import ext_headers, make_valid_event, pair_and_get_token
from tokentrace.infrastructure.persistence.models import BrowserObservation


def test_j_idempotent_duplicate_submission(app_ctx) -> None:
    client = app_ctx["client"]
    app = app_ctx["app"]
    token = pair_and_get_token(client, app_ctx["code"])

    evt = make_valid_event()
    r1 = client.post("/api/v1/browser-observations/batch", headers=ext_headers(token), json={"events": [evt]})
    assert r1.status_code == 200
    assert r1.json()["acceptedEventIds"] == [evt["event_id"]]

    # Replay exact same event_id (and also repeated within same batch)
    r2 = client.post("/api/v1/browser-observations/batch", headers=ext_headers(token), json={"events": [evt, evt]})
    assert r2.status_code == 200
    assert r2.json()["acceptedEventIds"] == [evt["event_id"]]
    assert r2.json()["duplicateCount"] == 2

    with app.state.session_factory() as db:
        rows = list(db.scalars(select(BrowserObservation)).all())
        assert len(rows) == 1


def test_k_partial_batch_acceptance(app_ctx) -> None:
    client = app_ctx["client"]
    token = pair_and_get_token(client, app_ctx["code"])

    existing = make_valid_event()
    assert (
        client.post("/api/v1/browser-observations/batch", headers=ext_headers(token), json={"events": [existing]}).status_code
        == 200
    )

    fresh = make_valid_event()
    invalid = make_valid_event()
    invalid["payload"]["source_origin"] = "https://bad.example/path?secret=1"

    res = client.post(
        "/api/v1/browser-observations/batch",
        headers=ext_headers(token),
        json={"events": [fresh, existing, invalid]},
    )
    assert res.status_code == 207
    body = res.json()
    assert body["outcome"] == "partially_accepted"
    assert set(body["acceptedEventIds"]) == {fresh["event_id"], existing["event_id"]}
    assert invalid["event_id"] not in body["acceptedEventIds"]
    assert len(body["rejected"]) == 1
    assert body["rejected"][0]["index"] == 2
    assert "secret=1" not in res.text


def test_l_no_acknowledgement_when_database_commit_fails(app_ctx) -> None:
    client = app_ctx["client"]
    app = app_ctx["app"]
    token = pair_and_get_token(client, app_ctx["code"])

    evt = make_valid_event()
    orig_factory = app.state.ingestion_service._session_factory

    class FailingSessionProxy:
        def __init__(self, inner):
            self._inner = inner

        def __enter__(self):
            self._sess = self._inner()
            return self

        def __exit__(self, exc_type, exc, tb):
            self._sess.close()

        def execute(self, *args, **kwargs):
            return self._sess.execute(*args, **kwargs)

        def commit(self):
            raise OperationalError("COMMIT", {}, Exception("database is locked"))

        def rollback(self):
            self._sess.rollback()

    app.state.ingestion_service._session_factory = lambda: FailingSessionProxy(orig_factory)
    try:
        res = client.post(
            "/api/v1/browser-observations/batch",
            headers=ext_headers(token),
            json={"events": [evt]},
        )
        assert res.status_code == 503
        assert res.json()["errorCode"] == "database_busy"
    finally:
        app.state.ingestion_service._session_factory = orig_factory

    # Verify zero records persisted
    with orig_factory() as db:
        assert list(db.scalars(select(BrowserObservation)).all()) == []

