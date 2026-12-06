"""Test E: Exact extension Origin and strict non-wildcard CORS validation."""

from __future__ import annotations

from tests.conftest import TEST_EXTENSION_ORIGIN, ext_headers, pair_and_get_token


def test_e_cors_preflight_and_exact_origin_enforcement(app_ctx) -> None:
    client = app_ctx["client"]

    # Approved preflight
    pre_ok = client.options(
        "/api/v1/browser-observations/batch",
        headers={
            "Host": "127.0.0.1:8765",
            "Origin": TEST_EXTENSION_ORIGIN,
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "Authorization, Content-Type, X-TokenTrace-Client",
        },
    )
    assert pre_ok.status_code == 200
    assert pre_ok.headers.get("access-control-allow-origin") == TEST_EXTENSION_ORIGIN
    assert pre_ok.headers.get("access-control-allow-origin") != "*"

    # Unapproved origins do not receive wildcard or reflected CORS approval
    for bad_origin in (
        "https://evil.example",
        "http://127.0.0.1:4173",
        "chrome-extension://" + "b" * 32,
    ):
        pre_bad = client.options(
            "/api/v1/browser-observations/batch",
            headers={
                "Host": "127.0.0.1:8765",
                "Origin": bad_origin,
                "Access-Control-Request-Method": "POST",
            },
        )
        assert pre_bad.headers.get("access-control-allow-origin") is None

        # Actual requests from unapproved origins fail with 403
        assert (
            client.get("/api/v1/health", headers={"Host": "127.0.0.1:8765", "Origin": bad_origin}).status_code == 403
        )

    # Stateful endpoints require BOTH configured extension Origin AND X-TokenTrace-Client even with valid token
    token = pair_and_get_token(client, app_ctx["code"])
    no_origin = client.get(
        "/api/v1/companion/status",
        headers={"Host": "127.0.0.1:8765", "Authorization": f"Bearer {token}"},
    )
    assert no_origin.status_code == 403

    no_client_hdr = client.get(
        "/api/v1/companion/status",
        headers={
            "Host": "127.0.0.1:8765",
            "Origin": TEST_EXTENSION_ORIGIN,
            "Authorization": f"Bearer {token}",
        },
    )
    assert no_client_hdr.status_code == 403

    assert client.get("/api/v1/companion/status", headers=ext_headers(token)).status_code == 200

