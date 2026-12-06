"""Bounded, key-isolated Google GenAI SDK adapter for opt-in Gemini investigation assistance."""

from __future__ import annotations

import os
import re
import time
from collections.abc import Callable
from typing import Any, Protocol

from google import genai
from google.genai import errors as genai_errors
from google.genai import types as genai_types

from tokentrace.domain.errors import CompanionError

TRANSIENT_HTTP_CODES = frozenset({408, 429, 500, 502, 503, 504})
KEY_PATTERN_RE = re.compile(r"(?:AIza[0-9A-Za-z_-]{16,}|AQ\.[0-9A-Za-z_.-]{16,})")

GEMINI_RESPONSE_SCHEMA = genai_types.Schema(
    type=genai_types.Type.OBJECT,
    required=[
        "summary",
        "evidence_assessment",
        "uncertainty_notes",
        "recommended_next_steps",
        "cited_evidence_ids",
    ],
    properties={
        "summary": genai_types.Schema(type=genai_types.Type.STRING),
        "evidence_assessment": genai_types.Schema(
            type=genai_types.Type.STRING,
            enum=[
                "confirmed_exfiltration_candidate",
                "ambiguous_correlation",
                "outside_docker_capture_scope",
                "insufficient_evidence",
                "browser_only_exposure",
                "telemetry_unavailable",
            ],
        ),
        "uncertainty_notes": genai_types.Schema(
            type=genai_types.Type.ARRAY,
            items=genai_types.Schema(type=genai_types.Type.STRING),
        ),
        "recommended_next_steps": genai_types.Schema(
            type=genai_types.Type.ARRAY,
            items=genai_types.Schema(type=genai_types.Type.STRING),
        ),
        "cited_evidence_ids": genai_types.Schema(
            type=genai_types.Type.ARRAY,
            items=genai_types.Schema(type=genai_types.Type.STRING),
        ),
    },
)


def resolve_gemini_api_key() -> str | None:
    """Resolve Gemini API key strictly from environment variables at call time."""
    for env_name in ("GEMINI_API_KEY", "GOOGLE_API_KEY"):
        raw = os.environ.get(env_name)
        if raw and raw.strip():
            return raw.strip()
    return None


def has_gemini_api_key() -> bool:
    return resolve_gemini_api_key() is not None


def scrub_api_key_material(text: str, api_key: str | None = None) -> str:
    """Ensure API key substrings never leak into exceptions, logs, or responses."""
    cleaned = str(text or "")
    if api_key:
        cleaned = cleaned.replace(api_key, "[REDACTED_API_KEY]")
    cleaned = KEY_PATTERN_RE.sub("[REDACTED_API_KEY]", cleaned)
    return cleaned


class GeminiClientProtocol(Protocol):
    """Protocol implemented by the real Google GenAI adapter and unit test fakes."""

    def generate_interpretation(
        self,
        *,
        model_name: str,
        system_instruction: str,
        prompt_payload_json: str,
        timeout_seconds: float,
        max_retries: int,
        max_output_chars: int,
    ) -> str:
        """Invoke Gemini and return raw JSON text matching GeminiInterpretationPayload."""


class GoogleGenAiClient:
    """Official `google-genai` SDK wrapper with explicit timeouts, bounded retries, and key scrubbing."""

    def __init__(
        self,
        *,
        api_key_resolver: Callable[[], str | None] = resolve_gemini_api_key,
        sdk_client_factory: Callable[..., Any] | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self._resolve_api_key = api_key_resolver
        self._sdk_client_factory = sdk_client_factory or genai.Client
        self._sleep = sleep_fn

    def generate_interpretation(
        self,
        *,
        model_name: str,
        system_instruction: str,
        prompt_payload_json: str,
        timeout_seconds: float,
        max_retries: int,
        max_output_chars: int,
    ) -> str:
        api_key = self._resolve_api_key()
        if not api_key:
            raise CompanionError(
                "gemini_unconfigured",
                "Gemini API key is not configured in environment (GEMINI_API_KEY or GOOGLE_API_KEY).",
                503,
            )

        timeout_ms = max(1000, int(float(timeout_seconds) * 1000))
        config = genai_types.GenerateContentConfig(
            system_instruction=system_instruction,
            temperature=0.1,
            max_output_tokens=min(4096, max(512, int(max_output_chars))),
            response_mime_type="application/json",
            response_schema=GEMINI_RESPONSE_SCHEMA,
        )
        http_opts = genai_types.HttpOptions(timeout=timeout_ms)

        attempts = max(1, min(4, int(max_retries) + 1))
        last_error: CompanionError | None = None

        for attempt in range(attempts):
            try:
                client = self._sdk_client_factory(api_key=api_key, http_options=http_opts)
                response = client.models.generate_content(
                    model=model_name,
                    contents=prompt_payload_json,
                    config=config,
                )
                raw_text = getattr(response, "text", None)
                if not isinstance(raw_text, str) or not raw_text.strip():
                    raise CompanionError(
                        "gemini_invalid_output",
                        "Gemini returned an empty or non-text response.",
                        502,
                    )
                if len(raw_text) > max_output_chars:
                    raise CompanionError(
                        "gemini_invalid_output",
                        "Gemini response exceeded maximum allowed character budget.",
                        502,
                    )
                return scrub_api_key_material(raw_text, api_key)
            except CompanionError:
                raise
            except TimeoutError:
                last_error = CompanionError(
                    "gemini_timeout",
                    "Gemini API request timed out; deterministic evidence remains intact.",
                    504,
                )
            except genai_errors.APIError as exc:
                status_code = getattr(exc, "code", None) or 503
                if status_code == 429:
                    last_error = CompanionError(
                        "gemini_rate_limited",
                        "Gemini API rate limit reached; retry later.",
                        429,
                    )
                elif status_code in TRANSIENT_HTTP_CODES:
                    last_error = CompanionError(
                        "gemini_unavailable",
                        f"Gemini API temporarily unavailable (HTTP {status_code}).",
                        503,
                    )
                elif status_code in {401, 403}:
                    raise CompanionError(
                        "gemini_auth_failed",
                        "Gemini API credentials were rejected by provider.",
                        502,
                    ) from None
                else:
                    raise CompanionError(
                        "gemini_unavailable",
                        f"Gemini API request failed (HTTP {status_code}).",
                        502,
                    ) from None
            except OSError as exc:
                msg = scrub_api_key_material(str(exc), api_key).lower()
                if "timed out" in msg or "timeout" in msg:
                    last_error = CompanionError(
                        "gemini_timeout",
                        "Gemini API network request timed out.",
                        504,
                    )
                else:
                    last_error = CompanionError(
                        "gemini_unavailable",
                        "Gemini API is unreachable or offline; deterministic analysis remains available.",
                        503,
                    )
            except Exception as exc:
                msg = scrub_api_key_material(str(exc), api_key).lower()
                if "timed out" in msg or "timeout" in msg:
                    last_error = CompanionError(
                        "gemini_timeout",
                        "Gemini API request timed out.",
                        504,
                    )
                else:
                    raise CompanionError(
                        "gemini_unavailable",
                        "Gemini API request could not be completed.",
                        503,
                    ) from None

            if attempt < attempts - 1:
                self._sleep(min(2.0, 0.25 * (2**attempt)))

        assert last_error is not None
        raise last_error

