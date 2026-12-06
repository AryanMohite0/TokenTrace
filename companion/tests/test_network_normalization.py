"""Test I: Network event schema compatibility and strict zero-leak sanitization."""

from __future__ import annotations

import json

import jsonschema

from tests.conftest import REPO_ROOT
from tokentrace.infrastructure.zeek.normalizer import normalize_zeek_record
from tokentrace.infrastructure.zeek.schemas import CaptureScope

SCHEMA_FILES = {
    "network.connection.observed": "network-connection.v1.schema.json",
    "network.dns.observed": "network-dns.v1.schema.json",
    "network.tls.observed": "network-tls.v1.schema.json",
    "network.http.observed": "network-http.v1.schema.json",
    "network.protocol_anomaly.observed": "network-protocol-anomaly.v1.schema.json",
}


def test_i_network_event_sanitization_and_json_schema_validation() -> None:
    sentinel_cred = "tt-sentinel-raw-cred-xyz987"
    sentinel_hmac = "a1b2c3d4e5f60718293a4b5c6d7e8f9011223344556677889900aabbccddeeff"
    sentinel_cookie = "session_cookie=super_secret_cookie_123"
    sentinel_query = f"?access_token={sentinel_cred}"
    sentinel_body = f'{{"token":"{sentinel_cred}"}}'
    sentinel_auth = f"Bearer {sentinel_cred}"

    raw_http = {
        "ts": 1765000020.5,
        "uid": "ChttpLeakTest1",
        "host": "collector.example:8080",
        "method": "POST",
        "status_code": 200,
        "uri": f"/collect{sentinel_query}",
        "cookie": sentinel_cookie,
        "authorization": sentinel_auth,
        "request_body": sentinel_body,
        "fingerprint": sentinel_hmac,
        "headers": {"Authorization": sentinel_auth, "Cookie": sentinel_cookie},
    }

    http_evt = normalize_zeek_record(
        raw_http,
        log_name="http.log",
        run_id="run-norm-1",
        capture_scope=CaptureScope.DOCKER_VISIBLE_TRAFFIC,
    )
    assert http_evt is not None
    serialized = json.dumps(http_evt.model_dump(mode="json"))

    for secret in (sentinel_cred, sentinel_hmac, sentinel_cookie, sentinel_query, sentinel_body, sentinel_auth, "/collect"):
        assert secret not in serialized

    assert http_evt.payload.hostname == "collector.example"
    assert http_evt.payload.http_method == "POST"
    assert http_evt.payload.response_status == 200

    # Validate all 5 normalized event types against shared JSON Schemas
    samples = [
        (
            "conn.log",
            {
                "ts": 1765000020.0,
                "uid": "C1",
                "id.orig_h": "192.168.65.3",
                "id.orig_p": 12345,
                "id.resp_h": "93.184.216.34",
                "id.resp_p": 80,
                "proto": "tcp",
                "service": "http",
            },
        ),
        (
            "dns.log",
            {
                "ts": 1765000020.1,
                "uid": "C2",
                "query": "example.com",
                "qtype_name": "A",
                "rcode_name": "NOERROR",
                "answers": ["93.184.216.34"],
            },
        ),
        (
            "ssl.log",
            {
                "ts": 1765000020.2,
                "uid": "C3",
                "server_name": "example.com",
                "version": "TLSv13",
                "established": True,
            },
        ),
        ("http.log", raw_http),
        (
            "weird.log",
            {"ts": 1765000020.3, "uid": "C4", "name": "possible_split_routing", "source": "TCP"},
        ),
    ]

    for log_name, raw in samples:
        evt = normalize_zeek_record(raw, log_name=log_name, run_id="run-norm-1")
        assert evt is not None
        schema_path = REPO_ROOT / "shared" / "contracts" / SCHEMA_FILES[evt.event_type]
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        jsonschema.validate(instance=evt.model_dump(mode="json"), schema=schema)

    # Unsafe query-containing DNS query_name must be rejected
    bad_dns = normalize_zeek_record(
        {"ts": 1765000020.4, "uid": "C5", "query": f"evil.example{sentinel_query}"},
        log_name="dns.log",
        run_id="run-norm-1",
    )
    assert bad_dns is None

