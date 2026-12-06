"""Tests H, I, and M: Schema compatibility, batch ingestion, and size limits."""

from __future__ import annotations

import json

import jsonschema
import pytest
from pydantic import ValidationError

from tests.conftest import SHARED_SCHEMA_PATH, ext_headers, make_valid_event, pair_and_get_token
from tokentrace.domain.events.browser_exposure import BrowserExposureEvent


def _validate_both(candidate: dict, schema: dict) -> tuple[bool, bool]:
    try:
        jsonschema.validate(instance=candidate, schema=schema)
        js_ok = True
    except jsonschema.ValidationError:
        js_ok = False

    try:
        BrowserExposureEvent.model_validate(candidate)
        pyd_ok = True
    except ValidationError:
        pyd_ok = False

    return js_ok, pyd_ok


def test_h_json_schema_and_pydantic_compatibility() -> None:
    schema = json.loads(SHARED_SCHEMA_PATH.read_text(encoding="utf-8"))

    valid_cases = [
        make_valid_event(),
        make_valid_event(
            source_origin="http://127.0.0.1:4173",
            destination_origin="https://api-v2.us-east-1.example.com:8443",
            request_method="OTHER",
            candidate_source="document.cookie",
            candidate_kind="jwt_shaped",
            candidate_label="jwt",
            match_type="exact_canonicalized_match",
        ),
    ]
    for valid in valid_cases:
        js_ok, pyd_ok = _validate_both(valid, schema)
        assert (js_ok, pyd_ok) == (True, True)

    invalid_cases = [
        {**make_valid_event(), "schema_version": "2.0"},
        {**make_valid_event(), "event_type": "network.http.observed"},
        {**make_valid_event(), "device_ref": "device-123"},
        {**make_valid_event(), "occurred_at": "2026-12-06T12:00:00+05:30"},
        {**make_valid_event(), "payload": {**make_valid_event()["payload"], "source_origin": "https://app.example/path"}},
        {**make_valid_event(), "payload": {**make_valid_event()["payload"], "destination_origin": "https://app.example?q=1"}},
        {**make_valid_event(), "payload": {**make_valid_event()["payload"], "candidate_source": "cookie"}},
        {**make_valid_event(), "payload": {**make_valid_event()["payload"], "candidate_label": "custom_secret_key"}},
        {**make_valid_event(), "payload": {**make_valid_event()["payload"], "requestId": "req-1"}},
    ]
    for bad in invalid_cases:
        js_ok, pyd_ok = _validate_both(bad, schema)
        assert (js_ok, pyd_ok) == (False, False), f"Schema/Pydantic mismatch for {bad}"


def test_i_browser_batch_ingestion_and_read_filtering(app_ctx) -> None:
    client = app_ctx["client"]
    token = pair_and_get_token(client, app_ctx["code"])

    e1 = make_valid_event(source_origin="https://alpha.example")
    e2 = make_valid_event(source_origin="https://beta.example", candidate_source="document.cookie")
    res = client.post(
        "/api/v1/browser-observations/batch",
        headers=ext_headers(token),
        json={"events": [e1, e2]},
    )
    assert res.status_code == 200
    data = res.json()
    assert data["outcome"] == "accepted"
    assert data["acceptedEventIds"] == [e1["event_id"], e2["event_id"]]

    listed = client.get("/api/v1/browser-observations", headers=ext_headers(token))
    assert listed.status_code == 200
    assert listed.json()["total"] == 2

    filtered = client.get(
        "/api/v1/browser-observations",
        params={"source_origin": "https://alpha.example"},
        headers=ext_headers(token),
    )
    assert filtered.status_code == 200
    assert len(filtered.json()["items"]) == 1
    assert filtered.json()["items"][0]["event_id"] == e1["event_id"]


def test_m_size_and_batch_bounds_enforcement(app_ctx) -> None:
    client = app_ctx["client"]
    token = pair_and_get_token(client, app_ctx["code"])

    # > 100 events in a single batch rejected cleanly
    too_many = [make_valid_event() for _ in range(101)]
    res_many = client.post(
        "/api/v1/browser-observations/batch",
        headers=ext_headers(token),
        json={"events": too_many},
    )
    assert res_many.status_code == 413
    assert res_many.json()["errorCode"] == "batch_too_large"

    # > 256 KiB raw request body rejected before JSON parse
    oversized_body = b'{"events":[' + (b'"' + b"x" * (263 * 1024) + b'"') + b"]}"
    res_big = client.post(
        "/api/v1/browser-observations/batch",
        headers={**ext_headers(token), "Content-Type": "application/json"},
        content=oversized_body,
    )
    assert res_big.status_code == 413
    assert res_big.json()["errorCode"] == "payload_too_large"

    #Spoofed small Content-Length with oversized streaming chunked body rejected by streaming byte counter
    def gen_oversized():
        yield b'{"events":["'
        for _ in range(30):
            yield b"a" * 10240
        yield b'"]}'

    res_stream = client.post(
        "/api/v1/browser-observations/batch",
        headers={**ext_headers(token), "Content-Type": "application/json"},
        content=gen_oversized(),
    )
    assert res_stream.status_code == 413
    assert res_stream.json()["errorCode"] == "payload_too_large"

    # Individual event > 16 KiB rejected individually inside valid batch size
    huge_event = make_valid_event()
    huge_event["payload"]["padding"] = "p" * (17 * 1024)
    res_item = client.post(
        "/api/v1/browser-observations/batch",
        headers=ext_headers(token),
        json={"events": [huge_event]},
    )
    assert res_item.status_code == 422
    assert res_item.json()["rejected"][0]["code"] == "event_too_large"

